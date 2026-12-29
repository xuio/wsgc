{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.wsgc;
  hasFastSchedule = cfg.fastIntervalSeconds != null;
  upsSentinels = cfg.settings.ups_sentinels or [ "/run/xuio-ups-protection/workloads-blocked.json" ];
  runArgs = lib.concatStringsSep " " (
    [
      "--config"
      (lib.escapeShellArg (toString cfg.policyFile))
      "run"
    ]
    ++ lib.optionals hasFastSchedule [
      "--profile"
      "full"
    ]
    ++ lib.optionals (cfg.prometheusOutputFile != null) [
      "--prometheus-out"
      (lib.escapeShellArg cfg.prometheusOutputFile)
    ]
  );
  fastRunArgs = lib.concatStringsSep " " [
    "--config"
    (lib.escapeShellArg (toString cfg.policyFile))
    "run"
    "--profile"
    "fast"
  ];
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
      exec wsgc ${runArgs}
    '';
  };
  fastRunScript = pkgs.writeShellApplication {
    name = "wsgc-scheduled-run-fast";
    runtimeInputs = [
      cfg.package
      pkgs.coreutils
      pkgs.git
      pkgs.openssh
      pkgs.util-linux
    ];
    text = ''
      export PATH="$PATH:/run/wrappers/bin:/run/current-system/sw/bin"
      exec wsgc ${fastRunArgs}
    '';
  };
  watchWritersScript = pkgs.writeShellApplication {
    name = "wsgc-watch-writers";
    runtimeInputs = [
      cfg.package
      pkgs.coreutils
      pkgs.openssh
      pkgs.procps
    ];
    text = ''
      export PATH="$PATH:/run/wrappers/bin:/run/current-system/sw/bin"
      exec wsgc --config ${lib.escapeShellArg (toString cfg.policyFile)} watch-writers
    '';
  };
in
{
  imports = [ (import ./common-options.nix { inherit config lib pkgs self; }) ];

  options.services.wsgc.fsJournal = {
    enable = lib.mkEnableOption "hardened read-only Linux fanotify dirty-directory journal for instant incremental wsgc scans";
    mountPoint = lib.mkOption {
      type = lib.types.str;
      default = "/";
      description = "Filesystem mountpoint watched via FAN_MARK_FILESYSTEM.";
    };
    outputFile = lib.mkOption {
      type = lib.types.str;
      default = "/run/wsgc-root-telemetry/dirty-dirs.json";
      description = "Atomic JSON dirty-directory journal path readable by unprivileged wsgc.";
    };
    maxEvents = lib.mkOption {
      type = lib.types.ints.positive;
      default = 8192;
      description = "Bounded ring-buffer capacity for recent dirty directory events.";
    };
  };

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

    systemd.services = {
      wsgc = {
        description = "wsgc deterministic AI-aware workspace garbage collector";
        unitConfig.ConditionPathExists = map (p: "!${p}") upsSentinels;
        serviceConfig = {
          Type = "oneshot";
          User = cfg.user;
          ExecStart = lib.getExe runScript;
          Nice = 10;
          IOSchedulingClass = "idle";
          CPUQuota = "25%";
          MemoryMax = "1G";
          NoNewPrivileges = true;
          PrivateTmp = !(cfg.settings.collectors.tmp_scratch.enabled or false);
        };
      };
    }
    // lib.optionalAttrs hasFastSchedule {
      wsgc-fast = {
        description = "wsgc fast-profile workspace scan and policy enforcement";
        unitConfig.ConditionPathExists = map (p: "!${p}") upsSentinels;
        serviceConfig = {
          Type = "oneshot";
          User = cfg.user;
          ExecStart = lib.getExe fastRunScript;
          Nice = 10;
          IOSchedulingClass = "idle";
          CPUQuota = "25%";
          MemoryMax = "768M";
          NoNewPrivileges = true;
          PrivateTmp = !(cfg.settings.collectors.tmp_scratch.enabled or false);
        };
      };
    }
    // lib.optionalAttrs cfg.watchWriters.enable {
      wsgc-watch-writers = {
        description = "wsgc lightweight live runaway-disk-writer watchdog";
        unitConfig.ConditionPathExists = map (p: "!${p}") upsSentinels;
        serviceConfig = {
          Type = "oneshot";
          User = cfg.user;
          ExecStart = lib.getExe watchWritersScript;
          Nice = 15;
          IOSchedulingClass = "idle";
          CPUQuota = "10%";
          MemoryMax = "128M";
          NoNewPrivileges = true;
          PrivateTmp = !(cfg.settings.collectors.tmp_scratch.enabled or false);
        };
      };
    }
    // lib.optionalAttrs cfg.fsJournal.enable {
      wsgc-fs-journal = {
        description = "Hardened read-only Linux fanotify dirty-directory journal for wsgc";
        wantedBy = [ "multi-user.target" ];
        serviceConfig = {
          Type = "simple";
          Restart = "on-failure";
          RestartSec = "5s";
          ExecStart = "${lib.getExe cfg.package} fs-journal --mount ${lib.escapeShellArg cfg.fsJournal.mountPoint} --output ${lib.escapeShellArg cfg.fsJournal.outputFile} --max-events ${toString cfg.fsJournal.maxEvents}";
          CapabilityBoundingSet = [
            "CAP_SYS_ADMIN"
            "CAP_DAC_READ_SEARCH"
          ];
          AmbientCapabilities = [
            "CAP_SYS_ADMIN"
            "CAP_DAC_READ_SEARCH"
          ];
          ProtectSystem = "strict";
          ProtectHome = "read-only";
          ReadWritePaths = [ (builtins.dirOf cfg.fsJournal.outputFile) ];
          RuntimeDirectory = "wsgc-root-telemetry";
          RuntimeDirectoryMode = "0755";
          RuntimeDirectoryPreserve = "yes";
          MemoryMax = "32M";
          CPUQuota = "2%";
          Nice = 19;
          IOSchedulingClass = "idle";
          PrivateNetwork = true;
        };
      };
    };

    systemd.timers = {
      wsgc = {
        description = "Periodic wsgc workspace scan and policy enforcement";
        wantedBy = [ "timers.target" ];
        timerConfig = {
          OnBootSec = "5m";
          OnUnitInactiveSec = "${toString cfg.intervalSeconds}s";
          RandomizedDelaySec = "60s";
          Unit = "wsgc.service";
        };
      };
    }
    // lib.optionalAttrs hasFastSchedule {
      wsgc-fast = {
        description = "Frequent fast-profile wsgc workspace scan";
        wantedBy = [ "timers.target" ];
        timerConfig = {
          OnBootSec = "2m";
          OnUnitInactiveSec = "${toString cfg.fastIntervalSeconds}s";
          RandomizedDelaySec = "30s";
          Unit = "wsgc-fast.service";
        };
      };
    }
    // lib.optionalAttrs cfg.watchWriters.enable {
      wsgc-watch-writers = {
        description = "Periodic lightweight wsgc runaway-writer watchdog";
        wantedBy = [ "timers.target" ];
        timerConfig = {
          OnBootSec = "2m";
          OnUnitInactiveSec = "${toString cfg.watchWriters.intervalSeconds}s";
          RandomizedDelaySec = "15s";
          Unit = "wsgc-watch-writers.service";
        };
      };
    };
  };
}
