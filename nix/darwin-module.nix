{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.wsgc;
  runScript = pkgs.writeShellApplication {
    name = "wsgc-scheduled-run";
    runtimeInputs = [
      cfg.package
      pkgs.coreutils
      pkgs.git
      pkgs.openssh
    ];
    text = ''
      export PATH="$PATH:/run/current-system/sw/bin:/opt/homebrew/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin:/usr/sbin:/sbin"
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

    launchd.user.agents.wsgc = {
      serviceConfig = {
        Label = "io.github.xuio.wsgc";
        ProgramArguments = [ "${runScript}/bin/wsgc-scheduled-run" ];
        ProcessType = "Background";
        LowPriorityBackgroundIO = true;
        Nice = 15;
        StartInterval = cfg.intervalSeconds;
        RunAtLoad = false;
        StandardOutPath = "/tmp/wsgc.out.log";
        StandardErrorPath = "/tmp/wsgc.err.log";
      };
    };
  };
}
