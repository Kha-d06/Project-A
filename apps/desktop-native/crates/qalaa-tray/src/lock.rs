//! One tray per user: a lock file created exclusively, holding the process
//! id. A lock whose process is gone (a crash) is replaced.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub struct TrayLock {
    path: PathBuf,
    pid: u32,
}

impl Drop for TrayLock {
    fn drop(&mut self) {
        // Only our own lock.
        if read_pid(&self.path) == Some(self.pid) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn read_pid(path: &Path) -> Option<u32> {
    fs::read_to_string(path).ok()?.split_whitespace().next()?.parse().ok()
}

fn create(path: &Path, pid: u32) -> io::Result<bool> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => {
            writeln!(file, "{pid}")?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}

/// The lock, or None while another live tray holds it. `alive` is for tests.
pub fn acquire(path: &Path, pid: u32, alive: impl Fn(u32) -> bool) -> io::Result<Option<TrayLock>> {
    for _ in 0..3 {
        if create(path, pid)? {
            return Ok(Some(TrayLock {
                path: path.to_owned(),
                pid,
            }));
        }
        match read_pid(path) {
            Some(holder) if holder != pid && alive(holder) => return Ok(None),
            _ => {
                // Stale: move it aside atomically, then confirm what was moved is still stale.
                let aside = path.with_extension(format!("stale-{pid}"));
                if fs::rename(path, &aside).is_err() {
                    continue;
                }
                match read_pid(&aside) {
                    Some(holder) if holder != pid && alive(holder) => {
                        let _ = fs::rename(&aside, path);
                        return Ok(None);
                    }
                    _ => {
                        let _ = fs::remove_file(&aside);
                    }
                }
            }
        }
    }
    Ok(None)
}

/// Whether a process with this id runs (for the lock).
pub fn process_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Ok(pid) = libc::pid_t::try_from(pid) else { return false };
        // SAFETY: kill with signal 0 only checks that the process exists.
        let result = unsafe { libc::kill(pid, 0) };
        result == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
        // SAFETY: the handle is checked and closed; GetExitCodeProcess writes into a local.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return false;
            }
            let mut code = 0u32;
            let ok = GetExitCodeProcess(handle, &mut code) != 0;
            CloseHandle(handle);
            ok && code == STILL_ACTIVE as u32
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("qalaa-tray-lock-{}-{}", std::process::id(), rand_suffix()));
        fs::create_dir_all(&dir).expect("dir");
        dir.join("tray.lock")
    }

    fn rand_suffix() -> u128 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    }

    #[test]
    fn one_holder_at_a_time_and_stale_locks_are_replaced() {
        let path = temp();
        let first = acquire(&path, 10, |p| p == 10).expect("io").expect("first gets it");
        assert!(acquire(&path, 11, |p| p == 10).expect("io").is_none(), "a live holder keeps it");
        drop(first);
        assert!(!path.exists(), "released on drop");
        fs::write(&path, "999999\n").expect("write");
        let taken = acquire(&path, 12, |_| false).expect("io");
        assert!(taken.is_some(), "a dead holder's lock is replaced");
        assert_eq!(read_pid(&path), Some(12));
    }

    #[test]
    fn this_process_is_alive() {
        assert!(process_alive(std::process::id()));
    }
}
