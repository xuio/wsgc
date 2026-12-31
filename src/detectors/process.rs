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
        #[cfg(target_os = "macos")]
        let (tmux_paths, docker_mounts, running_comms, (proc_ok, proc_paths, proc_path_comms)) =
            std::thread::scope(|s| {
                let h_docker = s.spawn(collect_container_bind_mounts);
                let h_comms_and_tmux = s.spawn(|| {
                    let running_comms = collect_macos_running_comms()
                        .unwrap_or_else(collect_running_process_names);
                    let tmux_paths = if should_query_tmux(&running_comms) {
                        collect_tmux_pane_paths()
                    } else {
                        Vec::new()
                    };
                    (running_comms, tmux_paths)
                });

                let proc_res = collect_macos_proc_snapshot();

                let (running_comms, tmux_paths) = h_comms_and_tmux.join().unwrap_or_default();
                let docker_mounts = h_docker.join().unwrap_or_default();
                (tmux_paths, docker_mounts, running_comms, proc_res)
            });

        #[cfg(target_os = "linux")]
        let (tmux_paths, docker_mounts, running_comms, (proc_ok, proc_paths, proc_path_comms)) =
            std::thread::scope(|s| {
                let h_docker = s.spawn(collect_container_bind_mounts);
                let (ok, user_pids, mut running_comms) = scan_linux_proc_entries(true);
                if !ok {
                    running_comms = collect_running_process_names();
                }
                let h_tmux =
                    should_query_tmux(&running_comms).then(|| s.spawn(collect_tmux_pane_paths));
                let proc_paths = if ok {
                    collect_linux_user_pid_paths(&user_pids)
                } else {
                    Vec::new()
                };

                let tmux_paths = h_tmux.and_then(|h| h.join().ok()).unwrap_or_default();
                let docker_mounts = h_docker.join().unwrap_or_default();
                (
                    tmux_paths,
                    docker_mounts,
                    running_comms,
                    (ok, proc_paths, Vec::new()),
                )
            });

        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let (tmux_paths, docker_mounts, running_comms, (proc_ok, proc_paths, proc_path_comms)) =
            std::thread::scope(|s| {
                let h_docker = s.spawn(collect_container_bind_mounts);
                let running_comms = collect_running_process_names();
                let tmux_paths = if should_query_tmux(&running_comms) {
                    collect_tmux_pane_paths()
                } else {
                    Vec::new()
                };
                let docker_mounts = h_docker.join().unwrap_or_default();
                (
                    tmux_paths,
                    docker_mounts,
                    running_comms,
                    (true, Vec::new(), Vec::new()),
                )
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

#[cfg(target_os = "macos")]
mod macos_libproc {
    use super::is_interesting_macos_proc_path;
    use jwalk::rayon::prelude::*;
    use std::collections::HashSet;
    use std::ffi::{OsStr, c_int, c_void};
    use std::mem::{offset_of, size_of};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::ptr;

    // Darwin `<sys/proc_info.h>` constants (verified against macOS SDK).
    const PROC_ALL_PIDS: u32 = 1;
    const PROC_UID_ONLY: u32 = 4;

    const MAXPATHLEN: usize = 1024;
    const PROC_PIDLISTFDS: c_int = 1;
    const PROC_PIDVNODEPATHINFO: c_int = 9;
    const PROC_PIDFDVNODEPATHINFO: c_int = 2;
    const PROX_FDTYPE_VNODE: u32 = 1;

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
    const _: () = assert!(size_of::<ProcFdInfo>() == 8);
    const _: () = assert!(size_of::<VinfoStat>() == 136);
    const _: () = assert!(size_of::<VnodeInfo>() == 152);
    const _: () = assert!(size_of::<VnodeInfoPath>() == 1176);
    const _: () = assert!(size_of::<ProcFileInfo>() == 24);
    const _: () = assert!(size_of::<ProcVnodePathInfo>() == 2352);
    const _: () =
        assert!(offset_of!(ProcVnodePathInfo, pvi_cdir) + offset_of!(VnodeInfoPath, vip_path) == 152);
    const _: () = assert!(size_of::<VnodeFdInfoWithPath>() == 1200);
    const _: () =
        assert!(offset_of!(VnodeFdInfoWithPath, pvip) + offset_of!(VnodeInfoPath, vip_path) == 176);

    unsafe extern "C" {
        fn proc_listpids(
            kind: u32,
            typeinfo: u32,
            buffer: *mut c_void,
            buffersize: c_int,
        ) -> c_int;
        fn proc_name(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
        fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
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

    fn list_pids(kind: u32, typeinfo: u32) -> Option<Vec<libc::pid_t>> {
        let est_bytes = unsafe { proc_listpids(kind, typeinfo, ptr::null_mut(), 0) };
        if est_bytes <= 0 {
            return None;
        }
        let est_count = (est_bytes as usize) / size_of::<libc::pid_t>();
        let mut pids = vec![0 as libc::pid_t; est_count.saturating_add(128)];
        let got_bytes = unsafe {
            proc_listpids(
                kind,
                typeinfo,
                pids.as_mut_ptr().cast::<c_void>(),
                (pids.len() * size_of::<libc::pid_t>()) as c_int,
            )
        };
        if got_bytes <= 0 {
            return None;
        }
        let got_count = ((got_bytes as usize) / size_of::<libc::pid_t>()).min(pids.len());
        pids.truncate(got_count);
        pids.retain(|&p| p > 0);
        Some(pids)
    }

    fn read_proc_name(pid: libc::pid_t) -> Option<String> {
        let mut buf = [0u8; 64];
        let n = unsafe { proc_name(pid, buf.as_mut_ptr().cast::<c_void>(), buf.len() as u32) };
        if n <= 0 {
            return None;
        }
        let len = (n as usize).min(buf.len());
        let nul = buf[..len].iter().position(|&b| b == 0).unwrap_or(len);
        if nul == 0 {
            return None;
        }
        let raw = String::from_utf8_lossy(&buf[..nul]);
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let base = Path::new(trimmed)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| trimmed.to_string());
        Some(base)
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

    fn read_proc_basename(pid: libc::pid_t) -> Option<String> {
        let mut buf = [0u8; 4096];
        let n = unsafe { proc_pidpath(pid, buf.as_mut_ptr().cast::<c_void>(), buf.len() as u32) };
        if n <= 0 {
            return None;
        }
        let len = (n as usize).min(buf.len());
        let nul = buf[..len].iter().position(|&b| b == 0).unwrap_or(len);
        if nul == 0 {
            return None;
        }
        let path = Path::new(OsStr::from_bytes(&buf[..nul]));
        path.file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
    }

    fn insert_comm_name(comms: &mut HashSet<String>, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let base = Path::new(trimmed)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| trimmed.to_string());
        comms.insert(base.to_ascii_lowercase());
    }

    /// Populate `running_comms` across ALL live PIDs (root + user daemons such as `backupd`,
    /// `launchd`, `nix-daemon`, `tmux`, and Xcode services) in ~0.3ms via a single
    /// `sysctl(CTL_KERN, KERN_PROC, KERN_PROC_ALL)` call — zero subprocesses and zero
    /// `PROC_PIDVNODEPATHINFO`/`PROC_PIDLISTFDS` calls on root/system daemons.
    ///
    /// For any process whose 16-byte `kinfo_proc.kp_proc.p_comm` is potentially truncated
    /// (`len >= 15`), enriches with `proc_pidpath` / `proc_name` so long service names like
    /// `CoreSimulatorService` / `com.apple.CoreSimulator.CoreSimulatorService` are preserved.
    pub(super) fn collect_running_comms() -> Option<HashSet<String>> {
        // Frozen 64-bit Darwin `<sys/sysctl.h>` `struct kinfo_proc` ABI layout (arm64 & x86_64).
        const KINFO_PROC_SIZE: usize = 648;
        const KINFO_P_PID_OFFSET: usize = 40;
        const KINFO_P_COMM_OFFSET: usize = 243;
        const KINFO_P_COMM_LEN: usize = 17; // MAXCOMLEN + 1

        let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_ALL];
        let mut size: libc::size_t = 0;
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                ptr::null_mut(),
                &mut size,
                ptr::null_mut(),
                0,
            )
        };
        if rc == 0 && size >= KINFO_PROC_SIZE && size.is_multiple_of(KINFO_PROC_SIZE) {
            let cap_entries = (size / KINFO_PROC_SIZE).saturating_add(64);
            let buf_bytes = cap_entries * KINFO_PROC_SIZE;
            // Allocate as `Vec<u64>` so buffer is 8-byte aligned for Darwin `kinfo_proc`.
            let mut aligned_buf = vec![0u64; buf_bytes.div_ceil(size_of::<u64>())];
            let mut out_bytes = aligned_buf.len() * size_of::<u64>();
            let rc2 = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    mib.len() as libc::c_uint,
                    aligned_buf.as_mut_ptr().cast::<c_void>(),
                    &mut out_bytes,
                    ptr::null_mut(),
                    0,
                )
            };
            if rc2 == 0
                && out_bytes >= KINFO_PROC_SIZE
                && out_bytes.is_multiple_of(KINFO_PROC_SIZE)
            {
                let raw = unsafe {
                    std::slice::from_raw_parts(
                        aligned_buf.as_ptr().cast::<u8>(),
                        out_bytes.min(aligned_buf.len() * size_of::<u64>()),
                    )
                };
                let count = raw.len() / KINFO_PROC_SIZE;
                let mut comms = HashSet::with_capacity(count);
                for chunk in raw.chunks_exact(KINFO_PROC_SIZE) {
                    let pid = i32::from_ne_bytes([
                        chunk[KINFO_P_PID_OFFSET],
                        chunk[KINFO_P_PID_OFFSET + 1],
                        chunk[KINFO_P_PID_OFFSET + 2],
                        chunk[KINFO_P_PID_OFFSET + 3],
                    ]);
                    let comm_field =
                        &chunk[KINFO_P_COMM_OFFSET..KINFO_P_COMM_OFFSET + KINFO_P_COMM_LEN];
                    let nul = comm_field
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(comm_field.len());
                    if nul > 0 {
                        let s = String::from_utf8_lossy(&comm_field[..nul]);
                        insert_comm_name(&mut comms, &s);
                    }
                    // `p_comm` is capped at MAXCOMLEN (16 bytes -> 15 chars + NUL);
                    // enrich truncated names with `proc_pidpath` / `proc_name`.
                    if nul >= 15 && pid > 0 {
                        if let Some(full) = read_proc_basename(pid) {
                            insert_comm_name(&mut comms, &full);
                        } else if let Some(name) = read_proc_name(pid) {
                            insert_comm_name(&mut comms, &name);
                        }
                    }
                }
                if !comms.is_empty() {
                    return Some(comms);
                }
            }
        }

        // Fallback: `proc_listpids(PROC_ALL_PIDS)` + `proc_name`.
        let pids = list_pids(PROC_ALL_PIDS, 0)?;
        let mut comms = HashSet::with_capacity(pids.len());
        for pid in pids {
            if let Some(name) = read_proc_name(pid) {
                insert_comm_name(&mut comms, &name);
            }
        }
        if comms.is_empty() { None } else { Some(comms) }
    }

    fn inspect_user_pid(pid: libc::pid_t, fd_buf: &mut Vec<ProcFdInfo>) -> Vec<(PathBuf, String)> {
        let comm = read_proc_name(pid).unwrap_or_else(|| String::from("process"));
        let mut out = Vec::new();
        let mut vpi: ProcVnodePathInfo = unsafe { std::mem::zeroed() };
        let mut vfd: VnodeFdInfoWithPath = unsafe { std::mem::zeroed() };

        let vpi_size = size_of::<ProcVnodePathInfo>() as c_int;
        let vfd_size = size_of::<VnodeFdInfoWithPath>() as c_int;
        let fd_elem_size = size_of::<ProcFdInfo>();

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
        {
            out.push((p, comm.clone()));
        }

        // 2. Open vnode file descriptors
        let fd_bytes = unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, ptr::null_mut(), 0) };
        if fd_bytes <= 0 {
            return out;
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
            return out;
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
            {
                out.push((p, comm.clone()));
            }
        }
        out
    }

    /// UID-filtered + Rayon-parallel macOS open-file/CWD snapshot using `proc_listpids(PROC_UID_ONLY)`.
    pub(super) fn collect_open_paths_snapshot() -> Option<super::MacosProcPaths> {
        let my_uid = unsafe { libc::geteuid() };
        let user_pids = list_pids(PROC_UID_ONLY, my_uid)?;

        let per_pid: Vec<Vec<(PathBuf, String)>> = if user_pids.len() > 24 {
            user_pids
                .par_iter()
                .copied()
                .map_init(
                    || Vec::<ProcFdInfo>::with_capacity(128),
                    |fd_buf, pid| inspect_user_pid(pid, fd_buf),
                )
                .collect()
        } else {
            let mut fd_buf = Vec::<ProcFdInfo>::with_capacity(128);
            user_pids
                .iter()
                .copied()
                .map(|pid| inspect_user_pid(pid, &mut fd_buf))
                .collect()
        };

        let mut paths = Vec::new();
        let mut path_comms = Vec::new();
        let mut seen: HashSet<PathBuf> = HashSet::new();
        for batch in per_pid {
            for (p, comm) in batch {
                if seen.insert(p.clone()) {
                    paths.push(p.clone());
                    path_comms.push((p, comm));
                }
            }
        }
        Some((paths, path_comms))
    }
}

#[cfg(target_os = "macos")]
fn collect_macos_running_comms() -> Option<HashSet<String>> {
    macos_libproc::collect_running_comms()
}

/// Zero-subprocess native macOS open-file/CWD inspector using UID-filtered `libproc` FFI
/// (`proc_listpids(PROC_UID_ONLY)`, `PROC_PIDVNODEPATHINFO`, `PROC_PIDLISTFDS`,
/// and `PROC_PIDFDVNODEPATHINFO`), parallelized via Rayon when `user_pids.len() > 24`.
#[cfg(target_os = "macos")]
fn collect_macos_libproc_snapshot() -> Option<MacosProcPaths> {
    macos_libproc::collect_open_paths_snapshot()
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
    if crate::fs::macos_tcc_skip_path(cache_dir) {
        return false;
    }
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

/// Zero-allocation filter for Linux `/proc/<pid>/{cwd,exe,fd/*}` symlink targets.
/// Immediately rejects non-path targets (`socket:[...]`, `pipe:[...]`, `anon_inode:[...]`,
/// `memfd:...`) whose first byte is not `b'/'`, root `/`, and standard non-workspace system
/// prefixes BEFORE allocating a `PathBuf` or `OsString`.
#[cfg(any(target_os = "linux", test))]
fn is_interesting_linux_proc_target(raw: &[u8]) -> bool {
    if raw.first().copied() != Some(b'/') || raw == b"/" {
        return false;
    }
    const SKIP_PREFIXES: &[&[u8]] = &[
        b"/dev/",
        b"/proc/",
        b"/sys/",
        b"/nix/store/",
        b"/usr/",
        b"/lib/",
        b"/lib64/",
        b"/etc/",
    ];
    !SKIP_PREFIXES.iter().any(|p| raw.starts_with(p))
        && raw != b"/dev"
        && raw != b"/proc"
        && raw != b"/sys"
}

#[cfg(any(target_os = "linux", test))]
fn parse_ascii_pid(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(val)
}

#[cfg(any(target_os = "linux", test))]
fn format_proc_subpath(buf: &mut [u8; 128], pid: u32, suffix: &[u8]) -> usize {
    use std::io::Write;
    let mut cur = std::io::Cursor::new(&mut buf[..]);
    let _ = write!(&mut cur, "/proc/{}", pid);
    let _ = cur.write_all(suffix);
    let _ = cur.write_all(&[0]);
    cur.position() as usize
}

/// Read a symlink via `libc::readlink` directly into a caller-supplied stack `[u8; 4096]`
/// buffer, allocating a `PathBuf` ONLY when the raw target passes `is_interesting_linux_proc_target`.
#[cfg(any(target_os = "linux", test))]
fn readlink_filtered_stack(cpath: &[u8], link_buf: &mut [u8; 4096]) -> Option<PathBuf> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    debug_assert!(cpath.last() == Some(&0));
    let n = unsafe {
        libc::readlink(
            cpath.as_ptr().cast::<libc::c_char>(),
            link_buf.as_mut_ptr().cast::<libc::c_char>(),
            link_buf.len(),
        )
    };
    if n <= 0 {
        return None;
    }
    let len = (n as usize).min(link_buf.len());
    let slice = &link_buf[..len];
    if !is_interesting_linux_proc_target(slice) {
        return None;
    }
    Some(PathBuf::from(OsStr::from_bytes(slice)))
}

#[cfg(any(target_os = "linux", test))]
struct DirGuard(*mut libc::DIR);

#[cfg(any(target_os = "linux", test))]
impl Drop for DirGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
}

/// Scan a directory of symlinks (e.g. `/proc/<pid>/fd`) with `libc::opendir`, `libc::readdir`,
/// and `libc::readlink` into a stack `[u8; 4096]` buffer, performing zero heap allocations for
/// `socket:`, `pipe:`, `anon_inode:`, `memfd:`, and non-workspace system paths.
#[cfg(any(target_os = "linux", test))]
fn scan_fd_dir_symlinks(dir_cpath: &[u8], link_buf: &mut [u8; 4096], out: &mut Vec<PathBuf>) {
    use std::ffi::CStr;

    let dirp = unsafe { libc::opendir(dir_cpath.as_ptr().cast::<libc::c_char>()) };
    if dirp.is_null() {
        return;
    }
    let _guard = DirGuard(dirp);

    let dir_bytes = dir_cpath.strip_suffix(&[0]).unwrap_or(dir_cpath);
    let mut entry_path = [0u8; 512];
    if dir_bytes.len() + 2 >= entry_path.len() {
        return;
    }
    entry_path[..dir_bytes.len()].copy_from_slice(dir_bytes);
    entry_path[dir_bytes.len()] = b'/';
    let prefix_len = dir_bytes.len() + 1;

    loop {
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            break;
        }
        let name_bytes = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()).to_bytes() };
        if name_bytes.is_empty() || name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        let total = prefix_len + name_bytes.len() + 1;
        if total > entry_path.len() {
            continue;
        }
        entry_path[prefix_len..prefix_len + name_bytes.len()].copy_from_slice(name_bytes);
        entry_path[prefix_len + name_bytes.len()] = 0;
        if let Some(p) = readlink_filtered_stack(&entry_path[..total], link_buf) {
            out.push(p);
        }
    }
}

#[cfg(target_os = "linux")]
fn read_linux_proc_comm(pid: u32) -> Option<String> {
    let mut path_buf = [0u8; 128];
    let _ = format_proc_subpath(&mut path_buf, pid, b"/comm");
    let fd = unsafe {
        libc::open(
            path_buf.as_ptr().cast::<libc::c_char>(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    let mut buf = [0u8; 64];
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
    unsafe {
        libc::close(fd);
    }
    if n <= 0 {
        return None;
    }
    let raw = String::from_utf8_lossy(&buf[..(n as usize).min(buf.len())]);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_ascii_lowercase())
    }
}

/// Parallel `/proc` PID discovery on Linux: enumerates numeric PIDs first, then inspects
/// `stat(2)` UID ownership and `/proc/<pid>/comm` in parallel via Rayon so root/other-UID
/// processes ONLY contribute to `running_comms` and skip `/proc/<pid>/{cwd,exe,fd}`
/// (eliminating hundreds of `EACCES` syscalls).
#[cfg(target_os = "linux")]
fn scan_linux_proc_entries(collect_comms: bool) -> (bool, Vec<u32>, HashSet<String>) {
    use jwalk::rayon::prelude::*;
    use std::os::unix::ffi::OsStrExt;

    let Ok(entries) = std::fs::read_dir("/proc") else {
        return (false, Vec::new(), HashSet::new());
    };
    let mut all_pids: Vec<u32> = Vec::with_capacity(256);
    for entry in entries.flatten() {
        if let Some(pid) = parse_ascii_pid(entry.file_name().as_bytes()) {
            all_pids.push(pid);
        }
    }

    let my_uid = unsafe { libc::geteuid() };
    let inspect_meta = |pid: u32| -> (Option<u32>, Option<String>) {
        let mut path_buf = [0u8; 128];
        let _ = format_proc_subpath(&mut path_buf, pid, b"");
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::stat(path_buf.as_ptr().cast::<libc::c_char>(), &mut st) } != 0 {
            return (None, None);
        }
        let comm = if collect_comms {
            read_linux_proc_comm(pid)
        } else {
            None
        };
        let user_pid = (st.st_uid == my_uid).then_some(pid);
        (user_pid, comm)
    };

    let results: Vec<(Option<u32>, Option<String>)> = if all_pids.len() > 16 {
        all_pids.par_iter().copied().map(inspect_meta).collect()
    } else {
        all_pids.iter().copied().map(inspect_meta).collect()
    };

    let mut user_pids = Vec::new();
    let mut running_comms = HashSet::new();
    for (user_pid, comm) in results {
        if let Some(p) = user_pid {
            user_pids.push(p);
        }
        if let Some(c) = comm {
            running_comms.insert(c);
        }
    }
    user_pids.sort_unstable();
    (true, user_pids, running_comms)
}

#[cfg(target_os = "linux")]
fn inspect_linux_pid(pid: u32, link_buf: &mut [u8; 4096]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut path_buf = [0u8; 128];

    // 1. /proc/<pid>/cwd
    let n = format_proc_subpath(&mut path_buf, pid, b"/cwd");
    if let Some(cwd) = readlink_filtered_stack(&path_buf[..n], link_buf) {
        out.push(cwd);
    }

    // 2. /proc/<pid>/exe
    let n = format_proc_subpath(&mut path_buf, pid, b"/exe");
    if let Some(exe) = readlink_filtered_stack(&path_buf[..n], link_buf) {
        out.push(exe);
    }

    // 3. /proc/<pid>/fd/*
    let n = format_proc_subpath(&mut path_buf, pid, b"/fd");
    scan_fd_dir_symlinks(&path_buf[..n], link_buf, &mut out);

    out
}

#[cfg(target_os = "linux")]
fn collect_linux_user_pid_paths(user_pids: &[u32]) -> Vec<PathBuf> {
    use jwalk::rayon::prelude::*;

    let per_pid: Vec<Vec<PathBuf>> = if user_pids.len() > 4 {
        user_pids
            .par_iter()
            .copied()
            .map_init(|| [0u8; 4096], |link_buf, pid| inspect_linux_pid(pid, link_buf))
            .collect()
    } else {
        let mut link_buf = [0u8; 4096];
        user_pids
            .iter()
            .copied()
            .map(|pid| inspect_linux_pid(pid, &mut link_buf))
            .collect()
    };

    let mut paths: Vec<PathBuf> = per_pid.into_iter().flatten().collect();
    paths.sort();
    paths.dedup();
    paths
}

#[cfg(target_os = "linux")]
fn collect_linux_proc_paths() -> (bool, Vec<PathBuf>) {
    let (ok, user_pids, _) = scan_linux_proc_entries(false);
    if !ok {
        return (false, Vec::new());
    }
    (true, collect_linux_user_pid_paths(&user_pids))
}

fn is_tmux_running_comm(running_comms: &HashSet<String>) -> bool {
    running_comms
        .iter()
        .any(|c| c == "tmux" || c.starts_with("tmux:") || c.starts_with("tmux "))
}

fn has_tmux_socket_dir() -> bool {
    let uid = unsafe { libc::geteuid() };
    let mut dirs = vec![PathBuf::from(format!("/tmp/tmux-{}", uid))];
    if let Some(tmpdir) = std::env::var_os("TMUX_TMPDIR").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(tmpdir).join(format!("tmux-{}", uid)));
    }
    if let Some(tmpdir) = std::env::var_os("TMPDIR").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(tmpdir).join(format!("tmux-{}", uid)));
    }
    dirs.into_iter().any(|d| {
        std::fs::read_dir(&d)
            .ok()
            .is_some_and(|mut rd| rd.next().is_some())
    })
}

/// Only spawn `tmux list-panes` when tmux is actually running (present in `running_comms`),
/// `$TMUX` is set, or a non-empty tmux socket directory exists.
fn should_query_tmux(running_comms: &HashSet<String>) -> bool {
    is_tmux_running_comm(running_comms)
        || std::env::var_os("TMUX").is_some_and(|v| !v.is_empty())
        || has_tmux_socket_dir()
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
    let mut out: Vec<PathBuf> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| canonical_or_raw(Path::new(l.trim())))
        .collect();
    out.sort();
    out.dedup();
    out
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

    let mut mounts: Vec<PathBuf> = docker_mounts.into_iter().chain(podman_mounts).collect();
    mounts.sort();
    mounts.dedup();
    mounts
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
        assert_eq!(has_open_files_now(&open_file_path), Ok(true));

        drop(held);
        assert_eq!(has_open_files_now(&open_file_path), Ok(false));

        // Native running_comms must see PID 1 (`launchd`) without calling /bin/ps.
        let comms = collect_macos_running_comms().expect("native macOS running_comms must succeed");
        assert!(
            comms.contains("launchd"),
            "expected launchd in native running_comms (len={})",
            comms.len()
        );
    }

    #[test]
    fn tmux_running_comm_detection_handles_server_and_plain_names() {
        assert!(!is_tmux_running_comm(&HashSet::new()));
        assert!(!is_tmux_running_comm(&HashSet::from(["zsh".to_string()])));
        assert!(is_tmux_running_comm(&HashSet::from(["tmux".to_string()])));
        assert!(is_tmux_running_comm(&HashSet::from([
            "tmux: server".to_string()
        ])));
    }

    #[test]
    fn linux_proc_zero_alloc_readlink_skips_non_files_and_system_paths() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        // Pure target filter checks.
        assert!(!is_interesting_linux_proc_target(b""));
        assert!(!is_interesting_linux_proc_target(b"/"));
        assert!(!is_interesting_linux_proc_target(b"socket:[123456]"));
        assert!(!is_interesting_linux_proc_target(b"pipe:[654321]"));
        assert!(!is_interesting_linux_proc_target(b"anon_inode:[eventpoll]"));
        assert!(!is_interesting_linux_proc_target(b"memfd:wayland-cursor"));
        assert!(!is_interesting_linux_proc_target(b"/dev/null"));
        assert!(!is_interesting_linux_proc_target(b"/dev/pts/3"));
        assert!(!is_interesting_linux_proc_target(b"/proc/1234/fd/5"));
        assert!(!is_interesting_linux_proc_target(b"/sys/fs/cgroup/user.slice"));
        assert!(!is_interesting_linux_proc_target(b"/nix/store/abc-glibc/lib/libc.so.6"));
        assert!(!is_interesting_linux_proc_target(b"/usr/bin/env"));
        assert!(!is_interesting_linux_proc_target(b"/lib/x86_64-linux-gnu/libc.so.6"));
        assert!(!is_interesting_linux_proc_target(b"/lib64/ld-linux-x86-64.so.2"));
        assert!(!is_interesting_linux_proc_target(b"/etc/ld.so.cache"));

        // Workspace, tmp, share, and Nix build sandboxes MUST pass!
        assert!(is_interesting_linux_proc_target(b"/home/moritz/dev/proj/target/debug/app"));
        assert!(is_interesting_linux_proc_target(b"/srv/share/corpus/wave.vcd"));
        assert!(is_interesting_linux_proc_target(b"/tmp/pytest-run/file.txt"));
        assert!(is_interesting_linux_proc_target(b"/nix/var/nix/builds/nix-123/src"));

        assert_eq!(parse_ascii_pid(b"12345"), Some(12345));
        assert_eq!(parse_ascii_pid(b"self"), None);
        assert_eq!(parse_ascii_pid(b""), None);

        let mut pbuf = [0u8; 128];
        let n = format_proc_subpath(&mut pbuf, 4242, b"/fd");
        assert_eq!(&pbuf[..n], b"/proc/4242/fd\0");

        // Exercise real POSIX opendir/readdir + libc::readlink stack-buffer path on a mock fd dir!
        let tmp = tempfile::TempDir::new().unwrap();
        let fd_dir = tmp.path().join("fd");
        std::fs::create_dir_all(&fd_dir).unwrap();
        symlink("socket:[99999]", fd_dir.join("0")).unwrap();
        symlink("pipe:[88888]", fd_dir.join("1")).unwrap();
        symlink("anon_inode:[eventfd]", fd_dir.join("2")).unwrap();
        symlink("memfd:test", fd_dir.join("3")).unwrap();
        symlink("/dev/null", fd_dir.join("4")).unwrap();
        symlink("/nix/store/abc-foo/bin/bar", fd_dir.join("5")).unwrap();
        symlink("/usr/lib/libfoo.so", fd_dir.join("6")).unwrap();
        symlink("/lib64/ld.so", fd_dir.join("7")).unwrap();
        symlink("/etc/passwd", fd_dir.join("8")).unwrap();
        symlink("/home/dev/project/target/out.o", fd_dir.join("9")).unwrap();
        symlink("/srv/share/sim/run.log", fd_dir.join("10")).unwrap();

        let mut dir_cpath = fd_dir.as_os_str().as_bytes().to_vec();
        dir_cpath.push(0);
        let mut link_buf = [0u8; 4096];
        let mut found = Vec::new();
        scan_fd_dir_symlinks(&dir_cpath, &mut link_buf, &mut found);
        found.sort();
        assert_eq!(
            found,
            vec![
                PathBuf::from("/home/dev/project/target/out.o"),
                PathBuf::from("/srv/share/sim/run.log"),
            ]
        );
    }
}
