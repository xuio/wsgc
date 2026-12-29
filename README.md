# `wsgc` — Deterministic, AI-Aware Workspace Garbage Collector

`wsgc` is a fast, drive-agnostic Rust workspace garbage collector for macOS and Linux developer workstations that run heavy AI coding agents, build fleets, and simulation workloads.

## Core Design Principles

1. **Deterministic core owns all safety & mutation; AI is advisory-only.**
   `wsgc` discovers candidates, enforces safety invariants, quarantines, restores, and deletes strictly through deterministic Rust code. The optional AI advisor (`wsgc advise`) operates over sanitized metadata and opaque candidate IDs (`cand_0001`), never reads raw file contents, never runs tools, and can **only** classify unknown directories, draft TOML rules for human review, or place extra holds (one-way caution).
2. **Never touches manually placed user files.**
   `wsgc` only operates inside explicitly configured roots bound to a volume UUID and filesystem device (`st_dev`), and only on verified machine/AI-generated artifacts:
   - Marker-verified build caches across monorepos up to depth 3 (`Cargo.toml` + `target/`, standard `CACHEDIR.TAG` content-verified directories, `package.json` + `node_modules`/`.next`/`.turbo`/`.vite`, Python `.venv`/`venv` + `__pycache__`/`.pytest_cache`/`.mypy_cache`/`.ruff_cache`, SwiftPM `Package.swift` + `.build/`, CMake `CMakeLists.txt` + `cmake-build-*`, Zig `build.zig` + `.zig-cache`/`zig-out`, Gradle, and Direnv `.direnv/`)
   - Universal worktree discovery (`~/.t3/worktrees` plus repo-local `.codex-worktrees/`, `.claude/worktrees/`, `.worktrees/`, `*-worktrees/`): **dehydrate** regenerable caches first; **prune** only after full git + T3 safety checks
   - Explicitly declared simulation scratch directories (never assumed disposable by default)
   - **Opt-in tool-native system collectors** (`[collectors.*]`): generation-aware Nix store dead paths & auto GC roots, Podman/Docker unused images & build caches, macOS Xcode & iOS Simulator runtimes/devices/DerivedData/DeviceSupport, global developer/AI caches (`uv`, Homebrew, SwiftPM, ESPHome, Go, pnpm, npm, Playwright, Camoufox, PyTorch, HuggingFace, Codex runtimes, Cargo registry tarballs, app updater caches), user-owned `/tmp`, `/var/tmp`, and macOS `$TMPDIR`, read-only VM/snapshot storage (`vm_storage`: Lima, Parallels, UTM, libvirt, btrfs snapshots), and large-file duplicate detection (`dedup`: 3-stage SHA-256 + APFS `F_LOG2PHYS` / Linux `FIEMAP` clone awareness, suggesting zero-data-loss CoW deduplication or manual removal).
   - **Top-down Bloat Radar (`wsgc radar`)**: read-only watch-zone scanner surfacing large unmanaged directories (`>= 5 GiB`) outside configured roots/collectors while hard-excluding personal directories (`Downloads`, `Documents`, `Desktop`, `Pictures`, `Movies`, `Music`, `Library`).
   - **Snapshot-delta provenance ledger & agent self-cleanup (`wsgc provenance`, `wsgc self-tag`, `wsgc hook-check`)**: persists compact directory size history in `<state_dir>/provenance.sqlite`, deterministically attributes growth to AI agents (`t3_code`, `codex`, `claude_code`, `ai_worker_queue`, cooperative leases) vs `human_or_unknown`, detects growth spikes & settled-thread leftovers, evaluates rate-limited agent nudges (`off` / `dry_run` / `notify`), and lets agents safely self-tag their own scratch directories inside configured roots without raw delete authority.
3. **Fail-closed multi-layer activity detection.**
   Every detector returns `active`, `idle`, or `unknown`. **Any `active` or `unknown` vetoes mutation:**
   - **T3 Code v2 integration:** WAL-safe read-only SQLite snapshot of `orchestration_v2_projection_threads` (`payload_json.worktreePath`), `projection_projects`, and `scheduled_tasks` + T3 CLI live state + Nightly schema canary (`~/.t3/worktrees` coverage).
   - **OS & agent activity:** `lsof` (macOS) / `/proc` + Docker bind mounts (Linux), `tmux list-panes`, non-blocking Cargo `.cargo-lock` checks, and Claude/Codex/Antigravity session recency.
   - **Cooperative leases & external queue adapters:** `wsgc lease run / hold / done` plus pluggable external queue detectors (e.g. `fsq` job files + timing-lease checks, failing closed when the controller host is unreachable).
4. **Recoverable quarantine with anti-race recheck.**
   Non-cache artifacts move atomically (`rename(2)`) into a same-volume quarantine directory with a post-rename open-file recheck (auto-restoring immediately if a process raced the rename), append-only JSONL audit journal, and `wsgc restore <id>`.
5. **Drive-agnostic, cross-OS, Nix-friendly.**
   Works on internal or external drives on macOS and Linux via a standalone TOML policy file, with NixOS and `nix-darwin` modules included in [`flake.nix`](flake.nix).

## Quick Start

```bash
# Scan declared roots (100% read-only)
wsgc --config examples/policy.toml scan

# Generate a deterministic cleanup plan (JSON or table)
wsgc --config examples/policy.toml plan --json

# Explain why a specific candidate is eligible or blocked
wsgc --config examples/policy.toml explain cand_0001

# Export sanitized metadata for a tool-less AI advisor (zero file contents)
wsgc --config examples/policy.toml advise export

# Validate an AI advisor JSON response (one-way authority: classify, draft rules, or hold)
wsgc --config examples/policy.toml advise validate proposal.json

# Export Prometheus textfile metrics
wsgc --config examples/policy.toml metrics --output /var/db/xuio-prometheus-textfiles/wsgc.prom

# Cooperative lease wrapper for remote/SSH worker commands
wsgc lease run --state-dir ~/.local/state/wsgc/leases --dir /path/to/worker --owner host:job1 -- cargo build
```

## Safety Invariants (Non-Overridable)

- Hard-coded denylist: `.git`, `.ssh`, `.gnupg`, `.env*`, `*secret*`, `*.key`, `*.pem`, `~/.t3/userdata`, `/nix/store`, and any root directory itself.
- Never follows symlinks (`lstat`) and never crosses filesystem boundaries (`st_dev`).
- Repo-local `.wsgc.toml` files can **only tighten** host policy (add protections, lengthen idle thresholds, narrow patterns); they can never add roots, enable classes, or weaken safety gates.
- Disk pressure never relaxes safety vetoes or shortens quarantine grace periods.
- Respects host UPS workload-block sentinels (e.g. `/run/xuio-ups-protection/workloads-blocked.json`, `/var/db/xuio-ups-shutdown/workloads-blocked.json`).

## Nix Integration

`flake.nix` exposes:
- `packages.<system>.default` (`wsgc`)
- `nixosModules.default` (`services.wsgc`)
- `darwinModules.default` (`services.wsgc`)
