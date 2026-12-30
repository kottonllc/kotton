// SPDX-License-Identifier: AGPL-3.0-or-later
//! How much space is free on the disk a directory is on, as this process's
//! account may use it: what the meter holds against its floor
//! (`crate::meter::Meter::above_the_floor`).

use std::io;
use std::path::Path;

/// The bytes this account may still write on the disk `dir` is on.
#[cfg(unix)]
pub fn free_space(dir: &Path) -> io::Result<u64> {
    let on = rustix::fs::statvfs(dir)?;
    Ok(on.f_bavail.saturating_mul(on.f_frsize))
}

/// The bytes this account may still write on the disk `dir` is on.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn free_space(dir: &Path) -> io::Result<u64> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let dir: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut free = 0u64;
    // SAFETY: `dir` ends in a NUL and outlives the call; `free` is one u64 to
    // write; the two counts not asked for may be null.
    let read = unsafe { GetDiskFreeSpaceExW(dir.as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut()) };
    if read == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(free)
}
