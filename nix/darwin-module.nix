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
  runArgList = [
    "--config"
    (toString cfg.policyFile)
    "run"
  ]
  ++ lib.optionals hasFastSchedule [
    "--profile"
    "full"
  ]
  ++ lib.optionals (cfg.prometheusOutputFile != null) [
    "--prometheus-out"
    cfg.prometheusOutputFile
  ];
  fastRunArgList = [
    "--config"
    (toString cfg.policyFile)
    "run"
    "--profile"
    "fast"
  ];
  watchWritersArgList = [
    "--config"
    (toString cfg.policyFile)
    "watch-writers"
  ];
  runArgs = lib.concatStringsSep " " (map lib.escapeShellArg runArgList);
  fastRunArgs = lib.concatStringsSep " " (map lib.escapeShellArg fastRunArgList);
  daemonEnv = {
    WSGC_DAEMON = "1";
    PATH = "/run/current-system/sw/bin:/opt/homebrew/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin:/usr/sbin:/sbin";
  }
  // lib.optionalAttrs (cfg.launcherProgram != null) {
    WSGC_BIN = lib.getExe cfg.package;
  };
  bundleAttrs = lib.optionalAttrs (cfg.associatedBundleIdentifier != null) {
    AssociatedBundleIdentifiers = cfg.associatedBundleIdentifier;
  };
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
    ];
    text = ''
      export PATH="$PATH:/run/current-system/sw/bin:/opt/homebrew/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin:/usr/sbin:/sbin"
      exec wsgc ${fastRunArgs}
    '';
  };
  watchWritersScript = pkgs.writeShellApplication {
    name = "wsgc-watch-writers";
    runtimeInputs = [
      cfg.package
      pkgs.coreutils
      pkgs.openssh
    ];
    text = ''
      export PATH="$PATH:/run/current-system/sw/bin:/opt/homebrew/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin:/usr/sbin:/sbin"
      exec wsgc --config ${lib.escapeShellArg (toString cfg.policyFile)} watch-writers
    '';
  };
in
{
  imports = [ (import ./common-options.nix { inherit config lib pkgs self; }) ];

  options.services.wsgc = {
    launcherProgram = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        Optional stable Developer-ID-signed launcher executable (e.g.
        `/Applications/WSGC.app/Contents/MacOS/wsgc-launcher`) that spawns
        `WSGC_BIN` as a child so macOS TCC Full Disk Access persists across
        Nix store rebuilds.
      '';
    };

    associatedBundleIdentifier = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional bundle identifier (e.g. `io.github.xuio.wsgc`) for launchd AssociatedBundleIdentifiers.";
    };

    fsJournal = {
    enable = lib.mkEnableOption "unprivileged macOS live FSEvents dirty-directory journal daemon for sub-millisecond wsgc scans";

    mountPoint = lib.mkOption {
      type = lib.types.str;
      default = "/";
      description = "Primary mount point watched by the live macOS FSEvents journal (also watches mounted local /Volumes/*).";
    };

    outputFile = lib.mkOption {
      type = lib.types.str;
      default = "/Users/${cfg.user}/.local/state/wsgc/dirty-dirs.json";
      description = "Atomic JSON ring-buffer file updated by `wsgc fs-journal`.";
    };

    maxEvents = lib.mkOption {
      type = lib.types.ints.positive;
      default = 16384;
      description = "Maximum dirty-directory events retained in the live FSEvents ring buffer.";
    };

    flushMs = lib.mkOption {
      type = lib.types.ints.positive;
      default = 2000;
      description = "FSEvents coalescing latency and JSON flush interval in milliseconds (higher values reduce fseventsd wakeups).";
    };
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
    environment.etc."wsgc/agent-hook.sh".source = pkgs.writeShellScript "wsgc-agent-hook" ''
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

    launchd.user.agents = {
      wsgc = {
        serviceConfig = {
          Label = "io.github.xuio.wsgc";
          ProgramArguments =
            if cfg.launcherProgram != null then
              [ cfg.launcherProgram ] ++ runArgList
            else
              [ "${runScript}/bin/wsgc-scheduled-run" ];
          EnvironmentVariables = daemonEnv;
          ProcessType = "Background";
          LowPriorityBackgroundIO = true;
          Nice = 15;
          StartInterval = cfg.intervalSeconds;
          RunAtLoad = false;
          StandardOutPath = "/tmp/wsgc.out.log";
          StandardErrorPath = "/tmp/wsgc.err.log";
        }
        // bundleAttrs;
      };
    }
    // lib.optionalAttrs hasFastSchedule {
      wsgc-fast = {
        serviceConfig = {
          Label = "io.github.xuio.wsgc-fast";
          ProgramArguments =
            if cfg.launcherProgram != null then
              [ cfg.launcherProgram ] ++ fastRunArgList
            else
              [ "${fastRunScript}/bin/wsgc-scheduled-run-fast" ];
          EnvironmentVariables = daemonEnv;
          ProcessType = "Background";
          LowPriorityBackgroundIO = true;
          Nice = 15;
          StartInterval = cfg.fastIntervalSeconds;
          RunAtLoad = false;
          StandardOutPath = "/tmp/wsgc-fast.out.log";
          StandardErrorPath = "/tmp/wsgc-fast.err.log";
        }
        // bundleAttrs;
      };
    }
    // lib.optionalAttrs cfg.watchWriters.enable {
      wsgc-watch-writers = {
        serviceConfig = {
          Label = "io.github.xuio.wsgc-watch-writers";
          ProgramArguments =
            if cfg.launcherProgram != null then
              [ cfg.launcherProgram ] ++ watchWritersArgList
            else
              [ "${watchWritersScript}/bin/wsgc-watch-writers" ];
          EnvironmentVariables = daemonEnv;
          ProcessType = "Background";
          LowPriorityBackgroundIO = true;
          Nice = 15;
          StartInterval = cfg.watchWriters.intervalSeconds;
          RunAtLoad = false;
          StandardOutPath = "/tmp/wsgc-watch-writers.out.log";
          StandardErrorPath = "/tmp/wsgc-watch-writers.err.log";
        }
        // bundleAttrs;
      };
    }
    // lib.optionalAttrs cfg.fsJournal.enable {
      wsgc-fs-journal = {
        serviceConfig = {
          Label = "io.github.xuio.wsgc-fs-journal";
          ProgramArguments = [
            "${lib.getExe cfg.package}"
            "fs-journal"
            "--mount"
            cfg.fsJournal.mountPoint
            "--output"
            cfg.fsJournal.outputFile
            "--max-events"
            (toString cfg.fsJournal.maxEvents)
            "--flush-ms"
            (toString cfg.fsJournal.flushMs)
          ];
          ProcessType = "Background";
          LowPriorityBackgroundIO = true;
          Nice = 19;
          KeepAlive = true;
          RunAtLoad = true;
          StandardOutPath = "/tmp/wsgc-fs-journal.out.log";
          StandardErrorPath = "/tmp/wsgc-fs-journal.err.log";
        };
      };
    };
  };
}
