{
  config,
  lib,
  pkgs,
  self,
  ...
}:
let
  tomlFormat = pkgs.formats.toml { };
in
{
  options.services.wsgc = {
    enable = lib.mkEnableOption "wsgc deterministic AI-aware workspace garbage collector";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.wsgc;
      description = "The wsgc binary package to install and run.";
    };

    user = lib.mkOption {
      type = lib.types.str;
      description = "Unprivileged workspace owner user that runs wsgc (wsgc never runs as root).";
    };

    intervalSeconds = lib.mkOption {
      type = lib.types.ints.positive;
      default = 1800;
      description = "Seconds between scheduled wsgc runs.";
    };

    policyFile = lib.mkOption {
      type = lib.types.path;
      readOnly = true;
      default = tomlFormat.generate "wsgc-policy.toml" config.services.wsgc.settings;
      description = "Generated immutable TOML policy file passed to wsgc.";
    };

    settings = lib.mkOption {
      type = tomlFormat.type;
      default = {
        mode = "report";
      };
      description = ''
        Structured policy rendered to TOML for wsgc (mode, volumes, roots,
        t3, external_queues, quarantine, telemetry, ups_sentinels).
      '';
    };

    prometheusOutputFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional Prometheus node_exporter textfile path written atomically after each run.";
    };

    agentHooks = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Whether to enable live agent hook notifications in /etc/wsgc/agent-hook.sh.
          Defaults to false (no-op helper script staged on disk; ~/.claude and ~/.codex
          are never modified automatically).
        '';
      };
    };
  };
}
