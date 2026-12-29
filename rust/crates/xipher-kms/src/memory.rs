//! What the system can do to keep the master seed in memory, and only there. None of it is possible everywhere.

use std::io;

#[cfg(unix)]
fn check(result: libc::c_int) -> io::Result<()> {
    match result {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Keeps the memory of this process out of crash dumps and, on Linux, away from other programs of the same user.
pub fn protect_process() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let no: libc::c_ulong = 0;
        // SAFETY: this only changes a flag of the process.
        check(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, no, no, no, no) })
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let nothing = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: the limit is valid, and it is only read.
        check(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &nothing) })
    }
    #[cfg(not(unix))]
    Ok(())
}

/// Keeps the memory with the secret from being swapped to a disk, until the process ends.
pub fn keep_out_of_swap(secret: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    // SAFETY: the memory belongs to the slice, and locking it doesn't change it.
    check(unsafe { libc::mlock(secret.as_ptr().cast(), secret.len()) })?;
    #[cfg(not(unix))]
    let _ = secret;
    Ok(())
}

/// Whether the file is on a disk, where somebody could restore it after it is deleted. Only Linux knows.
pub fn is_on_disk(path: &str) -> bool {
    #[cfg(target_os = "linux")]
    if let Ok(path) = std::ffi::CString::new(path) {
        const TMPFS: u32 = 0x0102_1994;
        const RAMFS: u32 = 0x8584_58f6;
        // SAFETY: zeros are a valid value, and the call only writes into it.
        let (result, info) = unsafe {
            let mut info: libc::statfs = std::mem::zeroed();
            (libc::statfs(path.as_ptr(), &mut info), info)
        };
        return result == 0 && ![TMPFS, RAMFS].contains(&(info.f_type as u32));
    }
    let _ = path;
    false
}
