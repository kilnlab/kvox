//! Isolated low-level OS resource probes (cgroup/host memory limit, live RSS,
//! `statvfs` disk free space, and `RLIMIT_NOFILE` file descriptor ceiling).
//!
//! Together with [`crate::fsync`], this module is strictly isolated to well-documented
//! POSIX/Darwin/Linux syscalls so the rest of the workspace remains 100% `#![deny(unsafe_code)]`.

#![allow(unsafe_code)]

use std::io;
use std::path::Path;

/// Filesystem capacity & unprivileged available bytes reported by `statvfs(2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskSpaceInfo {
    pub total_bytes: u64,
    pub avail_bytes: u64,
}

/// Detects the effective memory ceiling (bytes) visible to this process:
/// - On Linux: takes the minimum of cgroup v2 (`memory.max` across the hierarchy),
///   cgroup v1 (`memory.limit_in_bytes`), and host physical RAM (`/proc/meminfo` / `sysconf`).
/// - On macOS: queries `sysctlbyname("hw.memsize")`.
pub fn detect_memory_limit_bytes() -> u64 {
    let host = detect_host_memory_bytes();
    #[cfg(target_os = "linux")]
    {
        if let Some(cg) = detect_linux_cgroup_memory_limit(host) {
            return cg.min(host).max(16 * 1024 * 1024);
        }
    }
    host.max(16 * 1024 * 1024)
}

/// Computes the zero-config default safe memory budget (~62% of effective cgroup/host RAM)
/// leaving generous headroom for OS page cache, network buffers, and allocator overhead so
/// the kernel OOM Killer is never triggered.
pub fn default_memory_budget_bytes() -> usize {
    let avail = detect_memory_limit_bytes();
    let budget = avail.saturating_mul(62) / 100;
    let clamped = budget.clamp(32 * 1024 * 1024, usize::MAX as u64);
    clamped as usize
}

/// Returns the current resident set size (RSS) of this process in bytes, or `0` if unavailable.
pub fn current_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(res_pages_str) = statm.split_whitespace().nth(1) {
                if let Ok(res_pages) = res_pages_str.parse::<u64>() {
                    // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions or pointers.
                    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
                    if page_size > 0 {
                        return res_pages.saturating_mul(page_size as u64);
                    }
                }
            }
        }
        0
    }

    #[cfg(target_os = "macos")]
    {
        // Prefer `ri_phys_footprint` (`proc_pid_rusage(RUSAGE_INFO_V4)`): matches macOS
        // Jetsam / `vmmap` Physical Footprint and excludes already-purged `MADV_FREE_REUSABLE`
        // clean pages that `pti_resident_size` still counts until OS memory pressure.
        let mut ru = std::mem::MaybeUninit::<libc::rusage_info_v4>::zeroed();
        // SAFETY: `getpid()` returns the current PID; `ru` is a valid writable `rusage_info_v4`
        // buffer matching `RUSAGE_INFO_V4`.
        let ru_rc = unsafe {
            libc::proc_pid_rusage(
                libc::getpid(),
                libc::RUSAGE_INFO_V4,
                ru.as_mut_ptr().cast::<libc::rusage_info_t>(),
            )
        };
        if ru_rc == 0 {
            // SAFETY: `proc_pid_rusage` returned 0, confirming `ru` is initialized.
            let ru = unsafe { ru.assume_init() };
            if ru.ri_phys_footprint > 0 {
                return ru.ri_phys_footprint;
            }
        }

        let mut info = std::mem::MaybeUninit::<libc::proc_taskinfo>::zeroed();
        let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
        // SAFETY: `getpid()` returns the current PID; `info` is a valid writable buffer of
        // `size_of::<proc_taskinfo>()` bytes matching `PROC_PIDTASKINFO`.
        let rc = unsafe {
            libc::proc_pidinfo(
                libc::getpid(),
                libc::PROC_PIDTASKINFO,
                0,
                info.as_mut_ptr().cast::<libc::c_void>(),
                size,
            )
        };
        if rc == size {
            // SAFETY: `proc_pidinfo` returned `size`, confirming the entire struct was written.
            let info = unsafe { info.assume_init() };
            return info.pti_resident_size;
        }
        0
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        0
    }
}

/// Queries real filesystem capacity and available space (for unprivileged users) on `path`.
pub fn stat_disk_space(path: &Path) -> io::Result<DiskSpaceInfo> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let cpath = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "path contains interior NUL")
        })?;
        let mut st = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
        // SAFETY: `cpath` is a valid NUL-terminated path string and `st` points to a
        // properly aligned writable `libc::statvfs` struct.
        let rc = unsafe { libc::statvfs(cpath.as_ptr(), st.as_mut_ptr()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `statvfs` returned 0 so `st` is initialized.
        let st = unsafe { st.assume_init() };
        #[allow(clippy::unnecessary_cast)]
        let block_size = if st.f_frsize > 0 {
            st.f_frsize as u64
        } else {
            st.f_bsize as u64
        };
        #[allow(clippy::unnecessary_cast)]
        let total_bytes = (st.f_blocks as u64).saturating_mul(block_size);
        #[allow(clippy::unnecessary_cast)]
        let avail_bytes = (st.f_bavail as u64).saturating_mul(block_size);
        Ok(DiskSpaceInfo {
            total_bytes,
            avail_bytes,
        })
    }

    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(DiskSpaceInfo {
            total_bytes: 64 * 1024 * 1024 * 1024,
            avail_bytes: 32 * 1024 * 1024 * 1024,
        })
    }
}

/// Computes the zero-config adaptive disk minimum free-space watermark:
/// `min(10% of volume, 512 MiB)` (clamped safely for very small test volumes) so the volume
/// always retains sufficient blocks for `Compact` + `Defragment` + `Snapshot` recovery.
pub fn adaptive_disk_min_free_bytes(total_bytes: u64) -> u64 {
    if total_bytes == 0 {
        return 64 * 1024 * 1024;
    }
    let ten_pct = total_bytes / 10;
    let cap = 512 * 1024 * 1024u64;
    let floor = (16 * 1024 * 1024u64).min(total_bytes / 4);
    ten_pct.min(cap).max(floor)
}

/// Returns the process soft `RLIMIT_NOFILE` (maximum open file descriptors).
pub fn rlimit_nofile() -> u64 {
    #[cfg(unix)]
    {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `&mut rl` points to a valid `libc::rlimit` struct.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) };
        if rc == 0 && rl.rlim_cur > 0 {
            return rl.rlim_cur;
        }
        1024
    }

    #[cfg(not(unix))]
    {
        4096
    }
}

/// Computes the zero-config adaptive maximum concurrent client TCP connections based on
/// `RLIMIT_NOFILE`, reserving file descriptors for WAL/Cold/Snapshot/Peer sockets.
pub fn adaptive_max_client_conns() -> usize {
    let nofile = rlimit_nofile();
    let usable = nofile.saturating_sub(256);
    let max_conns = (usable.saturating_mul(70) / 100).clamp(64, 65_536);
    max_conns as usize
}

fn detect_host_memory_bytes() -> u64 {
    #[cfg(target_os = "macos")]
    {
        let mut mem: u64 = 0;
        let mut len = std::mem::size_of::<u64>();
        let name = b"hw.memsize\0";
        // SAFETY: `name` is NUL-terminated; `mem` and `len` are valid writable buffers.
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr().cast::<libc::c_char>(),
                (&mut mem as *mut u64).cast::<libc::c_void>(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 && mem > 0 {
            return mem;
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
            for line in meminfo.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    if let Some(kb_str) = rest.split_whitespace().next() {
                        if let Ok(kb) = kb_str.parse::<u64>() {
                            if kb > 0 {
                                return kb.saturating_mul(1024);
                            }
                        }
                    }
                }
            }
        }
        // SAFETY: `sysconf` with `_SC_PHYS_PAGES`/`_SC_PAGESIZE` takes no pointers.
        let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
        let page_sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if pages > 0 && page_sz > 0 {
            return (pages as u64).saturating_mul(page_sz as u64);
        }
    }

    4 * 1024 * 1024 * 1024 // conservative 4 GiB fallback
}

#[cfg(target_os = "linux")]
fn detect_linux_cgroup_memory_limit(host_mem: u64) -> Option<u64> {
    let mut best: Option<u64> = None;

    // 1. Check cgroup v2 hierarchy via `/proc/self/cgroup` (`0::/path`).
    if let Ok(cg_file) = std::fs::read_to_string("/proc/self/cgroup") {
        for line in cg_file.lines() {
            if let Some(rel) = line.strip_prefix("0::") {
                let rel_trimmed = rel.trim().trim_start_matches('/');
                let mut cur = std::path::PathBuf::from("/sys/fs/cgroup");
                if !rel_trimmed.is_empty() {
                    cur.push(rel_trimmed);
                }
                loop {
                    if let Some(limit) = parse_cgroup_mem_file(&cur.join("memory.max"), host_mem) {
                        best = Some(best.map_or(limit, |b| b.min(limit)));
                    }
                    if cur == Path::new("/sys/fs/cgroup") || !cur.pop() {
                        break;
                    }
                }
            }
        }
    }

    // 2. Fallback direct cgroup v2 root mount.
    if let Some(limit) = parse_cgroup_mem_file(Path::new("/sys/fs/cgroup/memory.max"), host_mem) {
        best = Some(best.map_or(limit, |b| b.min(limit)));
    }

    // 3. Fallback cgroup v1 (`memory.limit_in_bytes`).
    if best.is_none() {
        if let Some(limit) = parse_cgroup_mem_file(
            Path::new("/sys/fs/cgroup/memory/memory.limit_in_bytes"),
            host_mem,
        ) {
            best = Some(limit);
        }
    }

    best
}

#[cfg(target_os = "linux")]
fn parse_cgroup_mem_file(path: &Path, host_mem: u64) -> Option<u64> {
    let content = std::fs::read_to_string(path).ok()?;
    let trimmed = content.trim();
    if trimmed.is_empty() || trimmed == "max" {
        return None;
    }
    let val = trimmed.parse::<u64>().ok()?;
    // Cgroup v1 reports ~2^63 when unlimited; ignore values >= host_mem or huge sentinels.
    if val == 0 || val >= (1u64 << 60) || val >= host_mem {
        return None;
    }
    Some(val)
}

/// Configures mimalloc (when linked via `mimalloc-trim`) for rapid OS page return (25ms
/// purge delay instead of mimalloc v3's 1,000ms default) so bursty multi-MiB payloads never
/// linger in allocator free pools. MUST be invoked once at process startup before spawning
/// worker threads.
pub fn configure_allocator_low_rss() {
    #[cfg(feature = "mimalloc-trim")]
    {
        // Keep `mimalloc` crate referenced so linker retains `libmimalloc-sys` symbols.
        let _ = core::mem::size_of::<mimalloc::MiMalloc>();
        extern "C" {
            fn mi_option_set(option: libc::c_int, value: libc::c_long);
        }
        // `mi_option_purge_delay` == 15 in both mimalloc v2 and v3.
        const MI_OPTION_PURGE_DELAY: libc::c_int = 15;
        // SAFETY: Called once single-threaded at process startup before Tokio threads spawn.
        unsafe {
            mi_option_set(MI_OPTION_PURGE_DELAY, 50);
        }
    }
}

/// Hints the active allocators (`mi_collect(true)` for mimalloc, plus `malloc_zone_pressure_relief`
/// on macOS / `malloc_trim(0)` on Linux glibc) to release unused freed heap pages back to the OS
/// immediately after aggressive memory pressure relief, compaction, or defragmentation.
pub fn trim_process_allocator() {
    #[cfg(feature = "mimalloc-trim")]
    {
        let _ = core::mem::size_of::<mimalloc::MiMalloc>();
        extern "C" {
            fn mi_collect(force: bool);
        }
        // SAFETY: `mi_collect(true)` is thread-safe and eagerly collects abandoned/free segments.
        unsafe {
            mi_collect(true);
        }
    }

    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn malloc_zone_pressure_relief(
                zone: *mut libc::c_void,
                goal: libc::size_t,
            ) -> libc::size_t;
        }
        // SAFETY: Passing NULL requests pressure relief across all default malloc zones;
        // goal=0 requests releasing as much unused free space as safely possible.
        unsafe {
            let _ = malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        extern "C" {
            fn malloc_trim(pad: libc::size_t) -> libc::c_int;
        }
        // SAFETY: `malloc_trim(0)` is thread-safe in glibc and releases free top-of-heap
        // pages across arenas back to the kernel.
        unsafe {
            let _ = malloc_trim(0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_system_resource_probes() {
        let mem = detect_memory_limit_bytes();
        assert!(mem >= 64 * 1024 * 1024, "detected mem too small: {mem}");
        let budget = default_memory_budget_bytes();
        assert!(budget >= 32 * 1024 * 1024 && (budget as u64) <= mem);

        let rss = current_rss_bytes();
        assert!(rss > 0, "expected positive RSS on unix, got {rss}");

        let dir = tempfile::tempdir().expect("tempdir");
        let ds = stat_disk_space(dir.path()).expect("statvfs");
        assert!(ds.total_bytes > 0);
        assert!(ds.avail_bytes <= ds.total_bytes);

        let nofile = rlimit_nofile();
        assert!(nofile >= 64);
        let max_conns = adaptive_max_client_conns();
        assert!((64..=65_536).contains(&max_conns));

        assert_eq!(
            adaptive_disk_min_free_bytes(100 * 1024 * 1024 * 1024),
            512 * 1024 * 1024
        );
        assert_eq!(
            adaptive_disk_min_free_bytes(2 * 1024 * 1024 * 1024),
            2 * 1024 * 1024 * 1024 / 10
        );
    }
}
