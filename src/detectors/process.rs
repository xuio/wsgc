use crate::detectors::{
    ActivityState, DetectorHealth, DetectorVerdict, canonical_or_raw, paths_overlap,
};
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct ProcessSnapshot {
    pub healthy: bool,
    pub detail: String,
    pub tmux_paths: Vec<PathBuf>,
    pub docker_mounts: Vec<PathBuf>,
    pub proc_active_paths: Vec<PathBuf>,
    pub proc_path_comms: Vec<(PathBuf, String)>,
    pub running_comms: HashSet<String>,
}

impl ProcessSnapshot {
    pub fn capture() -> Self {
        let (tmux_paths, docker_mounts, running_comms, (proc_ok, proc_paths, proc_path_comms)) =
            std::thread::scope(|s| {
                let h_tmux = s.spawn(collect_tmux_pane_paths);
                let h_docker = s.spawn(collect_container_bind_mounts);
                let h_comms = s.spawn(collect_running_process_names);

                #[cfg(target_os = "linux")]
                let proc_res = {
                    let (ok, paths) = collect_linux_proc_paths();
                    (ok, paths, Vec::new())
                };
                #[cfg(target_os = "macos")]
                let proc_res = collect_macos_proc_snapshot();
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                let proc_res = (true, Vec::new(), Vec::new());

                let tmux_paths = h_tmux.join().unwrap_or_default();
                let docker_mounts = h_docker.join().unwrap_or_default();
                let running_comms = h_comms.join().unwrap_or_default();
                (tmux_paths, docker_mounts, running_comms, proc_res)
            });

        Self {
            healthy: proc_ok,
            detail: format!(
                "tmux_panes={}, container_mounts={}, proc_paths={}",
                tmux_paths.len(),
                docker_mounts.len(),
                proc_paths.len()
            ),
            tmux_paths,
            docker_mounts,
            proc_active_paths: proc_paths,
            proc_path_comms,
            running_comms,
        }
    }

    pub fn any_process_named(&self, names: &[&str]) -> bool {
        names
            .iter()
            .any(|n| self.running_comms.contains(&n.to_ascii_lowercase()))
    }

    pub fn health(&self) -> DetectorHealth {
        DetectorHealth {
            name: "os_process".into(),
            ok: self.healthy,
            detail: self.detail.clone(),
        }
    }

    /// Check if any live process, open file descriptor, tmux pane, container bind mount,
    /// or held Cargo lock touches `candidate`.
    pub fn check_path(&self, candidate: &Path) -> DetectorVerdict {
        if !self.healthy {
            return DetectorVerdict {
                detector: "os_process".into(),
                state: ActivityState::Unknown,
                reason: "process inspection unhealthy (fail-closed)".into(),
            };
        }

        let canon = canonical_or_raw(candidate);

        // 1. Check tmux pane CWDs (detached shells/agents inside candidate).
        for p in &self.tmux_paths {
            if p.starts_with(&canon) {
                return DetectorVerdict {
                    detector: "os_process".into(),
                    state: ActivityState::Active,
                    reason: format!("tmux pane CWD inside {}", p.display()),
                };
            }
        }

        // 2. Check Docker/Podman bind mounts (protects root-owned container processes;
        // ignore rootfs `/` mounts).
        for m in &self.docker_mounts {
            if m != Path::new("/") && paths_overlap(&canon, m) {
                return DetectorVerdict {
                    detector: "os_process".into(),
                    state: ActivityState::Active,
                    reason: format!("active container bind mount overlaps {}", m.display()),
                };
            }
        }

        // 3. Check Cargo lockfiles via non-blocking flock(2).
        for lock_candidate in [canon.join(".cargo-lock"), canon.join("target/.cargo-lock")] {
            if lock_candidate.is_file() && is_file_flocked(&lock_candidate) {
                return DetectorVerdict {
                    detector: "os_process".into(),
                    state: ActivityState::Active,
                    reason: format!("held Cargo flock at {}", lock_candidate.display()),
                };
            }
        }

        // 4. Platform-specific open-FD / CWD inspection (fast in-memory snapshot lookup —
        // ZERO recursive `lsof +D` walks during planning/provenance!).
        // Note: check `p.starts_with(&canon)` (open FD or CWD at/inside `candidate`),
        // NOT `canon.starts_with(p)`, so a daemon whose CWD is `/` or `/tmp` does not
        // falsely mark every path on the system as active.
        #[cfg(target_os = "linux")]
        {
            for p in &self.proc_active_paths {
                if p.starts_with(&canon) {
                    return DetectorVerdict {
                        detector: "os_process".into(),
                        state: ActivityState::Active,
                        reason: format!("Linux /proc CWD/FD open at {}", p.display()),
                    };
                }
            }
        }

        #[cfg(target_os = "macos")]
        {
            for (p, comm) in &self.proc_path_comms {
                if p.starts_with(&canon) {
                    return DetectorVerdict {
                        detector: "os_process".into(),
                        state: ActivityState::Active,
                        reason: format!("open file/CWD by {} at {}", comm, p.display()),
                    };
                }
            }
        }

        DetectorVerdict {
            detector: "os_process".into(),
            state: ActivityState::Idle,
            reason: "no open FDs, CWDs, tmux panes, container mounts, or held Cargo locks".into(),
        }
    }
}

/// Immediate targeted open-FD check used both pre-action and post-quarantine-rename.
pub fn has_open_files_now(path: &Path) -> Result<bool, String> {
    let canon = canonical_or_raw(path);
    #[cfg(target_os = "macos")]
    {
        let (ok, paths, _) = collect_macos_proc_snapshot();
        if !ok {
            return Err("macOS open-file snapshot failed (fail-closed)".into());
        }
        Ok(paths.iter().any(|p| p.starts_with(&canon)))
    }
    #[cfg(target_os = "linux")]
    {
        let (ok, paths) = collect_linux_proc_paths();
        if !ok {
            return Err("failed to inspect /proc".into());
        }
        Ok(paths.iter().any(|p| p.starts_with(&canon)))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = canon;
        Ok(false)
    }
}

#[cfg(target_os = "macos")]
fn is_interesting_macos_proc_path(path: &str) -> bool {
    path.starts_with('/')
        && path != "/"
        && !path.starts_with("/dev/")
        && !path.starts_with("/System/")
        && !path.starts_with("/usr/")
        && !path.starts_with("/nix/store/")
}

/// Fast macOS open-FD / CWD snapshot: tries zero-subprocess native `libproc` first
/// (~10ms), falling back to `lsof` automatically if `proc_listallpids` fails.
#[cfg(target_os = "macos")]
fn collect_macos_proc_snapshot() -> (bool, Vec<PathBuf>, Vec<(PathBuf, String)>) {
    if let Some((paths, path_comms)) = collect_macos_libproc_snapshot() {
        return (true, paths, path_comms);
    }
    collect_macos_lsof_snapshot()
}

#[cfg(target_os = "macos")]
type MacosProcPaths = (Vec<PathBuf>, Vec<(PathBuf, String)>);

/// Zero-subprocess native macOS open-file/CWD inspector using `libproc` FFI
/// (`proc_listallpids`, `PROC_PIDTBSDINFO`, `PROC_PIDVNODEPATHINFO`,
/// `PROC_PIDLISTFDS`, and `PROC_PIDFDVNODEPATHINFO`).
#[cfg(target_os = "macos")]
fn collect_macos_libproc_snapshot() -> Option<MacosProcPaths> {
    use std::ffi::{OsStr, c_char, c_int, c_void};
    use std::mem::{offset_of, size_of};
    use std::os::unix::ffi::OsStrExt;
    use std::ptr;

    const MAXCOMLEN: usize = 16;
    const MAXPATHLEN: usize = 1024;
    const PROC_PIDLISTFDS: c_int = 1;
    const PROC_PIDTBSDINFO: c_int = 3;
    const PROC_PIDVNODEPATHINFO: c_int = 9;
    const PROC_PIDFDVNODEPATHINFO: c_int = 2;
    const PROX_FDTYPE_VNODE: u32 = 1;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ProcBsdInfo {
        pbi_flags: u32,
        pbi_status: u32,
        pbi_xstatus: u32,
        pbi_pid: u32,
        pbi_ppid: u32,
        pbi_uid: libc::uid_t,
        pbi_gid: libc::gid_t,
        pbi_ruid: libc::uid_t,
        pbi_rgid: libc::gid_t,
        pbi_svuid: libc::uid_t,
        pbi_svgid: libc::gid_t,
        rfu_1: u32,
        pbi_comm: [c_char; MAXCOMLEN],
        pbi_name: [c_char; 2 * MAXCOMLEN],
        pbi_nfiles: u32,
        pbi_pgid: u32,
        pbi_pjobc: u32,
        e_tdev: u32,
        e_tpgid: u32,
        pbi_nice: i32,
        pbi_start_tvsec: u64,
        pbi_start_tvusec: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ProcFdInfo {
        proc_fd: i32,
        proc_fdtype: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct VinfoStat {
        vst_dev: u32,
        vst_mode: u16,
        vst_nlink: u16,
        vst_ino: u64,
        vst_uid: libc::uid_t,
        vst_gid: libc::gid_t,
        vst_atime: i64,
        vst_atimensec: i64,
        vst_mtime: i64,
        vst_mtimensec: i64,
        vst_ctime: i64,
        vst_ctimensec: i64,
        vst_birthtime: i64,
        vst_birthtimensec: i64,
        vst_size: libc::off_t,
        vst_blocks: i64,
        vst_blksize: i32,
        vst_flags: u32,
        vst_gen: u32,
        vst_rdev: u32,
        vst_qspare: [i64; 2],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct VnodeInfo {
        vi_stat: VinfoStat,
        vi_type: c_int,
        vi_pad: c_int,
        vi_fsid: libc::fsid_t,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct VnodeInfoPath {
        vip_vi: VnodeInfo,
        vip_path: [u8; MAXPATHLEN],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ProcFileInfo {
        fi_openflags: u32,
        fi_status: u32,
        fi_offset: libc::off_t,
        fi_type: i32,
        fi_guardflags: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ProcVnodePathInfo {
        pvi_cdir: VnodeInfoPath,
        pvi_rdir: VnodeInfoPath,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct VnodeFdInfoWithPath {
        pfi: ProcFileInfo,
        pvip: VnodeInfoPath,
    }

    // Compile-time Darwin ABI verification against <sys/proc_info.h>.
    const _: () = assert!(size_of::<ProcBsdInfo>() == 136);
    const _: () = assert!(offset_of!(ProcBsdInfo, pbi_uid) == 20);
    const _: () = assert!(offset_of!(ProcBsdInfo, pbi_comm) == 48);
    const _: () = assert!(offset_of!(ProcBsdInfo, pbi_name) == 64);
    const _: () = assert!(offset_of!(ProcBsdInfo, pbi_nfiles) == 96);
    const _: () = assert!(size_of::<ProcFdInfo>() == 8);
    const _: () = assert!(size_of::<VinfoStat>() == 136);
    const _: () = assert!(size_of::<VnodeInfo>() == 152);
    const _: () = assert!(size_of::<VnodeInfoPath>() == 1176);
    const _: () = assert!(size_of::<ProcFileInfo>() == 24);
    const _: () = assert!(size_of::<ProcVnodePathInfo>() == 2352);
    const _: () = assert!(offset_of!(ProcVnodePathInfo, pvi_cdir) + offset_of!(VnodeInfoPath, vip_path) == 152);
    const _: () = assert!(size_of::<VnodeFdInfoWithPath>() == 1200);
    const _: () = assert!(offset_of!(VnodeFdInfoWithPath, pvip) + offset_of!(VnodeInfoPath, vip_path) == 176);

    unsafe extern "C" {
        fn proc_listallpids(buffer: *mut c_void, buffersize: c_int) -> c_int;
        fn proc_pidinfo(
            pid: c_int,
            flavor: c_int,
            arg: u64,
            buffer: *mut c_void,
            buffersize: c_int,
        ) -> c_int;
        fn proc_pidfdinfo(
            pid: c_int,
            fd: c_int,
            flavor: c_int,
            buffer: *mut c_void,
            buffersize: c_int,
        ) -> c_int;
    }

    fn c_char_buf_to_string(buf: &[c_char]) -> String {
        let bytes: Vec<u8> = buf
            .iter()
            .take_while(|&&b| b != 0)
            .map(|&b| b as u8)
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn path_buf_from_c_bytes(buf: &[u8]) -> Option<PathBuf> {
        let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        if nul == 0 {
            return None;
        }
        let slice = &buf[..nul];
        let lossy = String::from_utf8_lossy(slice);
        if !is_interesting_macos_proc_path(&lossy) {
            return None;
        }
        Some(PathBuf::from(OsStr::from_bytes(slice)))
    }

    let my_uid = unsafe { libc::geteuid() };
    let est_count = unsafe { proc_listallpids(ptr::null_mut(), 0) };
    if est_count <= 0 {
        return None;
    }

    let mut pids = vec![0 as libc::pid_t; (est_count as usize).saturating_add(128)];
    let got_pids = unsafe {
        proc_listallpids(
            pids.as_mut_ptr().cast::<c_void>(),
            (pids.len() * size_of::<libc::pid_t>()) as c_int,
        )
    };
    if got_pids <= 0 {
        return None;
    }
    pids.truncate((got_pids as usize).min(pids.len()));

    let mut paths = Vec::new();
    let mut path_comms = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    let mut bsd: ProcBsdInfo = unsafe { std::mem::zeroed() };
    let mut vpi: ProcVnodePathInfo = unsafe { std::mem::zeroed() };
    let mut vfd: VnodeFdInfoWithPath = unsafe { std::mem::zeroed() };
    let mut fd_buf: Vec<ProcFdInfo> = Vec::with_capacity(128);

    let bsd_size = size_of::<ProcBsdInfo>() as c_int;
    let vpi_size = size_of::<ProcVnodePathInfo>() as c_int;
    let vfd_size = size_of::<VnodeFdInfoWithPath>() as c_int;
    let fd_elem_size = size_of::<ProcFdInfo>();

    for pid in pids {
        if pid <= 0 {
            continue;
        }
        let br = unsafe {
            proc_pidinfo(
                pid,
                PROC_PIDTBSDINFO,
                0,
                (&mut bsd as *mut ProcBsdInfo).cast::<c_void>(),
                bsd_size,
            )
        };
        if br < bsd_size {
            continue;
        }
        if bsd.pbi_uid != my_uid && bsd.pbi_ruid != my_uid {
            continue;
        }

        let name = c_char_buf_to_string(&bsd.pbi_name);
        let comm = if !name.is_empty() {
            name
        } else {
            let c = c_char_buf_to_string(&bsd.pbi_comm);
            if c.is_empty() {
                String::from("process")
            } else {
                c
            }
        };

        // 1. Current working directory (CWD)
        let vr = unsafe {
            proc_pidinfo(
                pid,
                PROC_PIDVNODEPATHINFO,
                0,
                (&mut vpi as *mut ProcVnodePathInfo).cast::<c_void>(),
                vpi_size,
            )
        };
        if vr >= vpi_size
            && let Some(p) = path_buf_from_c_bytes(&vpi.pvi_cdir.vip_path)
            && seen.insert(p.clone())
        {
            paths.push(p.clone());
            path_comms.push((p, comm.clone()));
        }

        // 2. Open vnode file descriptors
        let fd_bytes = unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, ptr::null_mut(), 0) };
        if fd_bytes <= 0 {
            continue;
        }
        let needed_fds = (fd_bytes as usize / fd_elem_size).saturating_add(32);
        if fd_buf.len() < needed_fds {
            fd_buf.resize(
                needed_fds,
                ProcFdInfo {
                    proc_fd: 0,
                    proc_fdtype: 0,
                },
            );
        }
        let got_fd_bytes = unsafe {
            proc_pidinfo(
                pid,
                PROC_PIDLISTFDS,
                0,
                fd_buf.as_mut_ptr().cast::<c_void>(),
                (fd_buf.len() * fd_elem_size) as c_int,
            )
        };
        if got_fd_bytes <= 0 {
            continue;
        }
        let n_fds = (got_fd_bytes as usize / fd_elem_size).min(fd_buf.len());
        for fd_entry in &fd_buf[..n_fds] {
            if fd_entry.proc_fdtype != PROX_FDTYPE_VNODE {
                continue;
            }
            let fr = unsafe {
                proc_pidfdinfo(
                    pid,
                    fd_entry.proc_fd,
                    PROC_PIDFDVNODEPATHINFO,
                    (&mut vfd as *mut VnodeFdInfoWithPath).cast::<c_void>(),
                    vfd_size,
                )
            };
            if fr >= vfd_size
                && let Some(p) = path_buf_from_c_bytes(&vfd.pvip.vip_path)
                && seen.insert(p.clone())
            {
                paths.push(p.clone());
                path_comms.push((p, comm.clone()));
            }
        }
    }

    Some((paths, path_comms))
}

/// Capture all open file/CWD paths for our UID in ONE fast kernel-table `lsof` pass
/// (~0.15s) instead of recursively invoking `lsof +D` on hundreds of directories.
#[cfg(target_os = "macos")]
fn collect_macos_lsof_snapshot() -> (bool, Vec<PathBuf>, Vec<(PathBuf, String)>) {
    let lsof_bin = if Path::new("/usr/sbin/lsof").is_file() {
        "/usr/sbin/lsof"
    } else {
        "lsof"
    };
    let uid = unsafe { libc::geteuid() }.to_string();
    let Ok(out) = crate::collectors::run_cmd_with_timeout(
        lsof_bin,
        &["-n", "-P", "-Fcn", "-u", &uid],
        std::time::Duration::from_secs(15),
    ) else {
        return (false, Vec::new(), Vec::new());
    };
    if !out.success && out.stdout.trim().is_empty() {
        return (false, Vec::new(), Vec::new());
    }

    let mut paths = Vec::new();
    let mut path_comms = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut cur_comm = String::from("process");

    for line in out.stdout.lines() {
        if let Some(rest) = line.strip_prefix('c') {
            cur_comm = rest.to_string();
        } else if let Some(rest) = line.strip_prefix('n')
            && is_interesting_macos_proc_path(rest)
        {
            let p = PathBuf::from(rest);
            if seen.insert(p.clone()) {
                paths.push(p.clone());
                path_comms.push((p, cur_comm.clone()));
            }
        }
    }

    (true, paths, path_comms)
}

fn is_file_flocked(path: &Path) -> bool {
    let Ok(file) = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .or_else(|_| OpenOptions::new().read(true).open(path))
    else {
        return false;
    };
    let fd = file.as_raw_fd();
    let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        unsafe {
            libc::flock(fd, libc::LOCK_UN);
        }
        false
    } else {
        let err = std::io::Error::last_os_error();
        err.kind() == std::io::ErrorKind::WouldBlock
    }
}

/// Check if `uv` currently holds a `flock(2)` on `<cache_dir>/.lock`.
pub fn is_uv_cache_locked(cache_dir: &Path) -> bool {
    let lock_path = cache_dir.join(".lock");
    if !lock_path.is_file() {
        return false;
    }
    is_file_flocked(&lock_path)
}

/// Parse a `uv` command-line argument iterator and return `true` if it invokes a
/// cache-mutating `uv` subcommand (`pip`, `sync`, `add`, `remove`, `lock`, `venv`,
/// `build`, `publish`, `cache`, `export`, `tree`, `python`, or `tool install`/
/// `tool upgrade`/`tool uninstall`).
///
/// Explicitly ignores long-lived read-only `uv tool uvx ...`, `uv tool run ...`,
/// `uvx ...` MCP servers, and non-`uv` processes.
pub fn is_uv_mutator_args<'a, I>(args: I) -> bool
where
    I: IntoIterator<Item = &'a str>,
{
    let mut iter = args.into_iter();
    let Some(arg0) = iter.next() else {
        return false;
    };
    let base = Path::new(arg0)
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_else(|| arg0.to_ascii_lowercase());
    if base != "uv" {
        return false;
    }

    fn takes_separate_value(flag: &str) -> bool {
        matches!(
            flag,
            "-C"
                | "--directory"
                | "--project"
                | "--config-file"
                | "--cache-dir"
                | "--python-preference"
                | "--python-fetch"
                | "--color"
                | "--allow-insecure-host"
                | "--index-url"
                | "--default-index"
                | "--exclude-newer"
        )
    }

    let mut subcmd: Option<&str> = None;
    while let Some(tok) = iter.next() {
        if tok == "--" {
            break;
        }
        if tok.starts_with('-') {
            if !tok.contains('=') && takes_separate_value(tok) {
                let _ = iter.next();
            }
            continue;
        }
        subcmd = Some(tok);
        break;
    }

    match subcmd {
        Some(
            "pip"
            | "sync"
            | "add"
            | "remove"
            | "lock"
            | "venv"
            | "build"
            | "publish"
            | "cache"
            | "export"
            | "tree"
            | "python",
        ) => true,
        Some("tool") => {
            while let Some(tok) = iter.next() {
                if tok == "--" {
                    break;
                }
                if tok.starts_with('-') {
                    if !tok.contains('=') && takes_separate_value(tok) {
                        let _ = iter.next();
                    }
                    continue;
                }
                return matches!(tok, "install" | "upgrade" | "uninstall");
            }
            false
        }
        _ => false,
    }
}

/// String wrapper around `is_uv_mutator_args` for whitespace-delimited command lines.
pub fn is_uv_mutator_cmdline(cmdline: &str) -> bool {
    is_uv_mutator_args(cmdline.split_whitespace())
}

/// Inspect live running process command lines and return `true` if any active `uv`
/// process is running a mutating subcommand (while ignoring long-lived read-only
/// `uv tool uvx ...` / `uvx ...` MCP servers).
///
/// Fail-closed: returns `true` if process command lines cannot be inspected.
pub fn is_uv_mutator_active() -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return true;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if !s.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let Ok(raw) = std::fs::read(entry.path().join("cmdline")) else {
                continue;
            };
            if raw.is_empty() {
                continue;
            }
            let parts: Vec<String> = raw
                .split(|&b| b == 0)
                .filter(|slice| !slice.is_empty())
                .map(|slice| String::from_utf8_lossy(slice).into_owned())
                .collect();
            if is_uv_mutator_args(parts.iter().map(String::as_str)) {
                return true;
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        let ps_bin = if Path::new("/bin/ps").is_file() {
            "/bin/ps"
        } else {
            "ps"
        };
        let Ok(out) = Command::new(ps_bin).args(["-eo", "args="]).output() else {
            return true;
        };
        if !out.status.success() {
            return true;
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|line| is_uv_mutator_cmdline(line.trim()))
    }
}

#[cfg(target_os = "linux")]
fn collect_linux_proc_paths() -> (bool, Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return (false, Vec::new());
    };
    let mut set = HashSet::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if !s.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let pid_dir = entry.path();
        if let Ok(cwd) = std::fs::read_link(pid_dir.join("cwd")) {
            set.insert(cwd);
        }
        if let Ok(fds) = std::fs::read_dir(pid_dir.join("fd")) {
            for fd in fds.flatten() {
                if let Ok(target) = std::fs::read_link(fd.path()) {
                    if target.is_absolute() {
                        set.insert(target);
                    }
                }
            }
        }
    }
    (true, set.into_iter().collect())
}

fn collect_tmux_pane_paths() -> Vec<PathBuf> {
    let Ok(out) = Command::new("tmux")
        .args(["list-panes", "-a", "-F", "#{pane_current_path}"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| canonical_or_raw(Path::new(l.trim())))
        .collect()
}

fn has_docker_socket() -> bool {
    use std::os::unix::fs::FileTypeExt;

    if std::env::var_os("DOCKER_HOST").is_some_and(|v| !v.is_empty()) {
        return true;
    }
    let is_live_sock = |p: &Path| std::fs::metadata(p).is_ok_and(|m| m.file_type().is_socket());
    for fixed in ["/var/run/docker.sock", "/run/docker.sock"] {
        if is_live_sock(Path::new(fixed)) {
            return true;
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let hp = Path::new(&home);
        for rel in [
            ".docker/run/docker.sock",
            ".orbstack/run/docker.sock",
            ".colima/default/docker.sock",
            ".rd/docker.sock",
        ] {
            if is_live_sock(&hp.join(rel)) {
                return true;
            }
        }
    }
    false
}

fn collect_single_engine_bind_mounts(bin: &str) -> Vec<PathBuf> {
    let Ok(ps) = Command::new(bin).args(["ps", "-q"]).output() else {
        return Vec::new();
    };
    if !ps.status.success() {
        return Vec::new();
    }
    let ids: Vec<String> = String::from_utf8_lossy(&ps.stdout)
        .lines()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if ids.is_empty() {
        return Vec::new();
    }
    let mut cmd = Command::new(bin);
    cmd.args([
        "inspect",
        "--format",
        "{{range .Mounts}}{{.Source}}\n{{end}}",
    ]);
    for id in &ids {
        cmd.arg(id);
    }
    let mut out = Vec::new();
    if let Ok(insp) = cmd.output()
        && insp.status.success()
    {
        for line in String::from_utf8_lossy(&insp.stdout).lines() {
            let t = line.trim();
            if !t.is_empty() {
                out.push(canonical_or_raw(Path::new(t)));
            }
        }
    }
    out
}

fn collect_container_bind_mounts() -> Vec<PathBuf> {
    let check_docker = has_docker_socket();
    let (docker_mounts, podman_mounts) = std::thread::scope(|s| {
        let h_docker = check_docker.then(|| s.spawn(|| collect_single_engine_bind_mounts("docker")));
        let podman_mounts = collect_single_engine_bind_mounts("podman");
        let docker_mounts = h_docker
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        (docker_mounts, podman_mounts)
    });

    let mut mounts = HashSet::new();
    for m in docker_mounts.into_iter().chain(podman_mounts) {
        mounts.insert(m);
    }
    mounts.into_iter().collect()
}

fn collect_running_process_names() -> HashSet<String> {
    let mut set = HashSet::new();
    let ps_bin = if Path::new("/bin/ps").is_file() {
        "/bin/ps"
    } else {
        "ps"
    };
    let Ok(out) = Command::new(ps_bin).args(["-eo", "comm="]).output() else {
        return set;
    };
    if !out.status.success() {
        return set;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let base = Path::new(trimmed)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| trimmed.to_string());
        set.insert(base.to_ascii_lowercase());
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ancestor_cwd_like_root_or_tmp_does_not_falsely_block_child_paths() {
        let snap = ProcessSnapshot {
            healthy: true,
            detail: "test".into(),
            tmux_paths: vec![PathBuf::from("/"), PathBuf::from("/tmp")],
            docker_mounts: vec![PathBuf::from("/")],
            proc_active_paths: vec![PathBuf::from("/"), PathBuf::from("/tmp")],
            proc_path_comms: vec![
                (PathBuf::from("/"), "init".into()),
                (PathBuf::from("/tmp"), "sh".into()),
            ],
            running_comms: HashSet::new(),
        };
        let target = Path::new("/tmp/wsgc-nonexistent-test-dir-12345");
        let v = snap.check_path(target);
        assert_eq!(v.state, ActivityState::Idle, "got unexpected block: {}", v.reason);

        // An actual tmux pane inside target MUST still block.
        let mut active_snap = snap;
        active_snap
            .tmux_paths
            .push(target.join("subdir"));
        assert_eq!(active_snap.check_path(target).state, ActivityState::Active);
    }

    #[test]
    fn uv_mutator_cmdline_distinguishes_mutators_from_mcp_uvx_servers() {
        // Read-only / long-lived MCP servers & non-uv processes MUST NOT block
        assert!(!is_uv_mutator_cmdline("uv tool uvx unifi-network-mcp@latest"));
        assert!(!is_uv_mutator_cmdline(
            "/opt/homebrew/bin/uv tool uvx --from git+https://example/mcp server"
        ));
        assert!(!is_uv_mutator_cmdline("uv --quiet tool run mcp-server-fetch"));
        assert!(!is_uv_mutator_cmdline("uvx unifi-network-mcp@latest"));
        assert!(!is_uv_mutator_cmdline("/Users/me/.local/bin/uvx --python 3.12 foo"));
        assert!(!is_uv_mutator_cmdline("uv tool list"));
        assert!(!is_uv_mutator_cmdline("uv --version"));
        assert!(!is_uv_mutator_cmdline("/bin/zsh -c uv sync"));
        assert!(!is_uv_mutator_cmdline(
            "python3 /Users/me/.cache/uv/archive-v0/abc/bin/unifi-network-mcp"
        ));

        // Mutating uv commands MUST block
        assert!(is_uv_mutator_cmdline("uv sync --frozen"));
        assert!(is_uv_mutator_cmdline("/opt/homebrew/bin/uv pip install numpy"));
        assert!(is_uv_mutator_cmdline("uv --directory /tmp/proj add requests"));
        assert!(is_uv_mutator_cmdline("uv -q --cache-dir /tmp/uv cache prune --ci"));
        assert!(is_uv_mutator_cmdline("uv remove foo"));
        assert!(is_uv_mutator_cmdline("uv lock"));
        assert!(is_uv_mutator_cmdline("uv venv .venv"));
        assert!(is_uv_mutator_cmdline("uv build"));
        assert!(is_uv_mutator_cmdline("uv publish"));
        assert!(is_uv_mutator_cmdline("uv export"));
        assert!(is_uv_mutator_cmdline("uv tree"));
        assert!(is_uv_mutator_cmdline("uv python install 3.12"));
        assert!(is_uv_mutator_cmdline("uv tool install ruff"));
        assert!(is_uv_mutator_cmdline("uv tool upgrade --all"));
        assert!(is_uv_mutator_cmdline("uv tool uninstall ruff"));
    }

    #[test]
    fn uv_cache_lock_detects_held_flock() {
        let tmp = tempfile::TempDir::new().unwrap();
        assert!(!is_uv_cache_locked(tmp.path()));

        let lock_path = tmp.path().join(".lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        assert!(!is_uv_cache_locked(tmp.path()));

        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(rc, 0);
        assert!(is_uv_cache_locked(tmp.path()));

        unsafe {
            libc::flock(file.as_raw_fd(), libc::LOCK_UN);
        }
        assert!(!is_uv_cache_locked(tmp.path()));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_libproc_snapshot_detects_own_cwd_and_open_file() {
        let tmp = tempfile::TempDir::new().unwrap();
        let open_file_path = tmp.path().join("held_open.bin");
        let held = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&open_file_path)
            .unwrap();

        let canon_file = canonical_or_raw(&open_file_path);
        let canon_cwd = canonical_or_raw(&std::env::current_dir().unwrap());

        let (paths, _path_comms) =
            collect_macos_libproc_snapshot().expect("native macOS libproc snapshot must succeed");
        assert!(
            paths.iter().any(|p| p == &canon_file),
            "expected libproc to detect open file {}",
            canon_file.display()
        );
        if is_interesting_macos_proc_path(&canon_cwd.to_string_lossy()) {
            assert!(
                paths.iter().any(|p| p == &canon_cwd),
                "expected libproc to detect own CWD {}",
                canon_cwd.display()
            );
        }

        let snap = ProcessSnapshot::capture();
        assert!(snap.healthy);
        assert_eq!(
            snap.check_path(tmp.path()).state,
            ActivityState::Active,
            "open file inside tempdir must block check_path"
        );
        assert_eq!(has_open_files_now(tmp.path()), Ok(true));

        drop(held);
        assert_eq!(has_open_files_now(tmp.path()), Ok(false));
    }
}
