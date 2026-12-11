//! Isolated low-level OS file synchronization, page-cache eviction, and preallocation primitives.
//!
//! This is the ONLY module in the workspace permitted to use `unsafe` code,
//! strictly scoped to POSIX/Darwin/Linux `fcntl`/`fsync`/`fallocate`/`posix_fadvise`
//! syscalls on live file descriptors.

#![allow(unsafe_code)]

use std::fs::File;
use std::io;
use std::path::Path;

/// Durability barrier mode for WAL and Snapshot persistence.
///
/// On macOS (Darwin), stock Go `etcd` invokes `fcntl(fd, F_FULLFSYNC)` on every
/// WAL flush. On Linux, `fdatasync(2)` (`File::sync_data`) on `fallocate`-preallocated
/// WAL segments provides the physical durability barrier without extra inode-size metadata
/// flushes. Therefore `SyncMode::Full` is the default and MUST be used for
/// apples-to-apples comparisons against `etcd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SyncMode {
    /// Strictest physical durability barrier (`F_FULLFSYNC` on macOS, `fdatasync` on Linux).
    #[default]
    Full,
    /// POSIX `fsync(fd)` (flushes OS buffers to drive cache; weaker than `F_FULLFSYNC` on macOS).
    Fsync,
    /// Disable disk sync barriers (testing/ablation only — never use for durable benchmarks).
    None,
}

impl std::str::FromStr for SyncMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "full" | "fullfsync" => Ok(Self::Full),
            "fsync" => Ok(Self::Fsync),
            "none" | "unsafe-no-fsync" => Ok(Self::None),
            other => Err(format!(
                "invalid wal sync mode '{other}', expected one of: full, fsync, none"
            )),
        }
    }
}

/// Flushes a file to persistent storage according to `mode`.
pub fn sync_file(file: &File, mode: SyncMode) -> io::Result<()> {
    match mode {
        SyncMode::None => Ok(()),
        SyncMode::Fsync => fsync_raw(file),
        SyncMode::Full => full_fsync_raw(file),
    }
}

/// Flushes directory metadata (needed after segment creation or atomic snapshot rename).
/// On Linux, always invokes `fsync(2)` (with `EINTR` retry) rather than `fdatasync(2)`
/// because directory entry persistence requires full metadata fsync.
pub fn sync_dir(dir: &Path, mode: SyncMode) -> io::Result<()> {
    if mode == SyncMode::None {
        return Ok(());
    }
    let f = File::open(dir)?;
    #[cfg(target_os = "macos")]
    {
        sync_file(&f, mode)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        fsync_raw(&f)
    }
    #[cfg(not(unix))]
    {
        sync_file(&f, mode)
    }
}

/// Hints the OS kernel to bypass or drop unified page cache pages for background sequential
/// writes (snapshots, cold value log segments, preallocated WAL segments) so they do not
/// flood dirty pages and stall foreground WAL durability barriers.
///
/// - On macOS: toggles sticky `fcntl(fd, F_NOCACHE, 1/0)`.
/// - On Linux: invokes `posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED)` when `enabled` is `true`
///   (and `POSIX_FADV_NORMAL` when `false`). Callers writing snapshots/cold segments invoke this
///   both before writes (macOS) and after `sync_file` (Linux page-cache eviction of clean pages).
pub fn set_nocache(file: &File, enabled: bool) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        let flag: libc::c_int = i32::from(enabled);
        // SAFETY: `fd` is a valid open file descriptor borrowed from `&File`, and
        // `F_NOCACHE` takes a single `c_int` flag on Darwin.
        let rc = unsafe { libc::fcntl(fd, libc::F_NOCACHE, flag) };
        if rc == -1 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOTSUP) && err.raw_os_error() != Some(libc::EINVAL)
            {
                return Err(err);
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        let advice = if enabled {
            libc::POSIX_FADV_DONTNEED
        } else {
            libc::POSIX_FADV_NORMAL
        };
        // SAFETY: `fd` is a valid open file descriptor borrowed from `&File`.
        // `offset = 0, len = 0` advises the kernel over the entire file range.
        // `posix_fadvise` returns 0 on success or a positive errno value directly.
        let rc = unsafe { libc::posix_fadvise(fd, 0, 0, advice) };
        if rc != 0
            && rc != libc::EINVAL
            && rc != libc::ESPIPE
            && rc != libc::ENOSYS
            && rc != libc::EBADF
        {
            return Err(io::Error::from_raw_os_error(rc));
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (file, enabled);
        Ok(())
    }
}

/// Preallocates `size` bytes on disk for a newly created WAL segment so sequential
/// writes avoid per-write extent allocation metadata updates during `F_FULLFSYNC` / `fdatasync`.
///
/// - On Linux: uses native `fallocate(fd, 0, 0, size)` to reserve contiguous zeroed extents on
///   ext4/xfs/btrfs without sparse holes; falls back to `posix_fallocate` and finally `set_len`
///   only on filesystems reporting `EOPNOTSUPP`/`ENOSYS`/`EINVAL` (preserving real `ENOSPC`/`EIO`
///   errors).
/// - On macOS: uses `fcntl(fd, F_PREALLOCATE, ...)` + `set_len`.
pub fn preallocate(file: &File, size: u64) -> io::Result<()> {
    if size == 0 {
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        let len = libc::off_t::try_from(size).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "preallocate size overflows off_t",
            )
        })?;
        let mut fstore = libc::fstore_t {
            fst_flags: libc::F_ALLOCATEALL,
            fst_posmode: libc::F_PEOFPOSMODE,
            fst_offset: 0,
            fst_length: len,
            fst_bytesalloc: 0,
        };
        // SAFETY: `fd` is an open file descriptor borrowed from `&File` for the duration
        // of the syscall, and `&mut fstore` points to a valid `libc::fstore_t` struct.
        let rc = unsafe { libc::fcntl(fd, libc::F_PREALLOCATE, &mut fstore) };
        if rc == -1 {
            let err = io::Error::last_os_error();
            // ENOTSUP or EINVAL (e.g. tmpfs or already allocated) is non-fatal;
            // fall through to set_len.
            if err.raw_os_error() != Some(libc::ENOTSUP) && err.raw_os_error() != Some(libc::EINVAL)
            {
                return Err(err);
            }
        }
        file.set_len(size)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        let len = libc::off_t::try_from(size).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "preallocate size overflows off_t",
            )
        })?;

        // 1. Primary path: Linux native `fallocate(fd, mode=0, offset=0, len)` allocates
        //    real disk extents and extends the file size atomically without sparse holes.
        loop {
            // SAFETY: `fd` is a valid open file descriptor borrowed from `&File`, and
            // `len > 0` fits within `libc::off_t`.
            let rc = unsafe { libc::fallocate(fd, 0, 0, len) };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            let raw = err.raw_os_error();
            if raw == Some(libc::EINTR) {
                continue;
            }
            // Only fall back when the underlying filesystem/kernel lacks `fallocate` support;
            // propagate real errors like `ENOSPC`, `EIO`, `EFBIG`, `EACCES`.
            let unsupported = raw == Some(libc::EOPNOTSUPP)
                || raw == Some(libc::ENOSYS)
                || raw == Some(libc::EINVAL);
            if !unsupported {
                return Err(err);
            }
            break;
        }

        // 2. Fallback path: POSIX `posix_fallocate` (note: returns 0 or positive errno directly).
        loop {
            // SAFETY: `fd` is a valid open file descriptor borrowed from `&File`, and
            // `len > 0` fits within `libc::off_t`.
            let rc = unsafe { libc::posix_fallocate(fd, 0, len) };
            if rc == 0 {
                return Ok(());
            }
            if rc == libc::EINTR {
                continue;
            }
            let unsupported = rc == libc::EOPNOTSUPP
                || rc == libc::ENOSYS
                || rc == libc::EINVAL
                || rc == libc::ESPIPE;
            if !unsupported {
                return Err(io::Error::from_raw_os_error(rc));
            }
            break;
        }

        // 3. Final fallback (e.g. exotic FUSE/virtual filesystems): logical `ftruncate`.
        file.set_len(size)?;
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        file.set_len(size)?;
        Ok(())
    }
}

#[cfg(unix)]
fn fsync_raw(file: &File) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = file.as_raw_fd();
    loop {
        // SAFETY: `fd` is a valid open file descriptor borrowed from `&File`.
        let rc = unsafe { libc::fsync(fd) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    }
}

#[cfg(not(unix))]
fn fsync_raw(file: &File) -> io::Result<()> {
    file.sync_data()
}

#[cfg(target_os = "macos")]
fn full_fsync_raw(file: &File) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = file.as_raw_fd();
    loop {
        // SAFETY: `fd` is a valid open file descriptor borrowed from `&File`, and
        // `F_FULLFSYNC` takes no additional pointer arguments on Darwin.
        let rc = unsafe { libc::fcntl(fd, libc::F_FULLFSYNC) };
        if rc != -1 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if err.raw_os_error() == Some(libc::ENOTSUP) {
            return fsync_raw(file);
        }
        return Err(err);
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn full_fsync_raw(file: &File) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = file.as_raw_fd();
    loop {
        // SAFETY: `fd` is a valid open file descriptor borrowed from `&File`.
        let rc = unsafe { libc::fdatasync(fd) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    }
}

#[cfg(not(unix))]
fn full_fsync_raw(file: &File) -> io::Result<()> {
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn test_preallocate_and_sync_modes() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("seg.wal");
        let mut f = File::options()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .expect("open");
        preallocate(&f, 0).expect("preallocate 0");
        preallocate(&f, 1024 * 1024).expect("preallocate");
        assert_eq!(f.metadata().expect("meta").len(), 1024 * 1024);
        set_nocache(&f, true).expect("set_nocache true");
        f.write_all(b"hello kvox").expect("write");
        sync_file(&f, SyncMode::None).expect("sync none");
        sync_file(&f, SyncMode::Fsync).expect("sync fsync");
        sync_file(&f, SyncMode::Full).expect("sync full");
        set_nocache(&f, true).expect("evict cache after sync");
        set_nocache(&f, false).expect("set_nocache false");
        sync_dir(dir.path(), SyncMode::Full).expect("sync dir");
    }
}
