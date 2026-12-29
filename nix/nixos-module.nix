{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.wsgc;
  upsSentinels = cfg.settings.ups_sentinels or [ "/run/xuio-ups-protection/workloads-blocked.json" ];
  runScript = pkgs.writeShellApplication {
    name = "wsgc-scheduled-run";
    runtimeInputs = [
      cfg.package
      pkgs.coreutils
      pkgs.git
      pkgs.openssh
      pkgs.util-linux
    ];
    text = ''
      export PATH="$PATH:/run/wrappers/bin:/run/current-system/sw/bin"
      exec wsgc --config ${lib.escapeShellArg (toString cfg.policyFile)} \
        run \
        ${lib.optionalString (cfg.prometheusOutputFile != null) "--prometheus-out ${lib.escapeShellArg cfg.prometheusOutputFile}"}
    '';
  };
in
{
  imports = [ (import ./common-options.nix { inherit config lib pkgs self; }) ];

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.user != "root";
        message = "services.wsgc.user must be an unprivileged workspace owner, never root.";
      }
    ];

    environment.systemPackages = [ cfg.package ];
    environment.etc."wsgc/policy.toml".source = cfg.policyFile;
    environment.etc."wsgc/agent-hook.sh" = {
      mode = "0755";
      text = ''
        #!/usr/bin/env bash
        set -euo pipefail
        ${if cfg.agentHooks.enable then ''
        [ "''${WSGC_HOOK_DISABLE:-0}" = "1" ] && exit 0
        exec ${lib.getExe cfg.package} --config ${lib.escapeShellArg (toString cfg.policyFile)} hook-check --cwd "''${1:-$PWD}" || true
        '' else ''
        # wsgc agent hook helper is staged but DISABLED (services.wsgc.agentHooks.enable = false).
        # Run `wsgc hooks print` to view the ready-to-enable Claude/Codex snippets.
        exit 0
        ''}
      '';
    };

    systemd.services.wsgc = {
      description = "wsgc deterministic AI-aware workspace garbage collector";
      unitConfig.ConditionPathExists = map (p: "!${p}") upsSentinels;
      serviceConfig = {
        Type = "oneshot";
        User = cfg.user;
        ExecStart = lib.getExe runScript;
        Nice = 10;
        IOSchedulingClass = "idle";
        CPUQuota = "25%";
        MemoryMax = "512M";
        NoNewPrivileges = true;
        PrivateTmp = !(cfg.settings.collectors.tmp_scratch.enabled or false);
      };
    };

    systemd.timers.wsgc = {
      description = "Periodic wsgc workspace scan and policy enforcement";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "5m";
        OnUnitInactiveSec = "${toString cfg.intervalSeconds}s";
        RandomizedDelaySec = "60s";
        Unit = "wsgc.service";
      };
    };
  };
}
