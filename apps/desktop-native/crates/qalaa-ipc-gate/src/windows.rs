//! Windows: a named pipe whose security descriptor is set when it is created.
//!
//! - DACL: `O:<user SID>D:P(A;;GA;;;<user SID>)`. Only this user may open
//!   the pipe; the DACL is protected (`P`), so nothing is inherited. Everyone,
//!   other users and services get no access at all, read included.
//! - The first instance is created with FILE_FLAG_FIRST_PIPE_INSTANCE. If any
//!   pipe of that name already exists (a squatter), creation fails and the gate
//!   exits; there is no fallback to a weaker listener.
//! - PIPE_REJECT_REMOTE_CLIENTS: no connections over the network.
//! - Each client's process token user SID must equal this process's, checked
//!   before a byte is read. A client that can't be inspected is refused.
//!
//! Reads and writes use overlapped I/O, so a pending read doesn't block a write
//! on the same handle.

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::Arc;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetLengthSid, GetTokenInformation, IsValidSid, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use crate::relay::{pump_client, ClientWriter, Hub, Peer, Up};

const BUFFER: u32 = 64 * 1024;

fn wide(text: &str) -> Vec<u16> {
    std::ffi::OsStr::new(text).encode_wide().chain(std::iter::once(0)).collect()
}

/// A handle closed when the last owner drops it.
struct Owned(HANDLE);
// SAFETY: kernel handles may be used from any thread; overlapped operations on
// this one each carry their own OVERLAPPED and event.
unsafe impl Send for Owned {}
// SAFETY: as above.
unsafe impl Sync for Owned {}
impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by this value and closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// The token user SID of a process, as bytes.
fn process_sid(process: HANDLE) -> io::Result<Vec<u8>> {
    let mut token: HANDLE = null_mut();
    // SAFETY: `token` receives a new handle, closed below.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = Owned(token);
    let mut needed = 0u32;
    // SAFETY: size query with a null buffer.
    unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut needed) };
    if needed == 0 || needed > 4096 {
        return Err(io::Error::other("unexpected token information size"));
    }
    // u64 elements keep the buffer aligned for TOKEN_USER.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: the buffer holds `needed` bytes.
    if unsafe { GetTokenInformation(token.0, TokenUser, buffer.as_mut_ptr().cast(), needed, &mut needed) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: GetTokenInformation(TokenUser) filled the buffer with a TOKEN_USER.
    let sid = unsafe { (*(buffer.as_ptr() as *const TOKEN_USER)).User.Sid };
    // SAFETY: `sid` points into `buffer`, which is alive.
    if unsafe { IsValidSid(sid) } == 0 {
        return Err(io::Error::other("invalid SID"));
    }
    // SAFETY: a valid SID of GetLengthSid bytes.
    let length = unsafe { GetLengthSid(sid) } as usize;
    // SAFETY: as above.
    Ok(unsafe { std::slice::from_raw_parts(sid as *const u8, length) }.to_vec())
}

fn sid_string(sid: &[u8]) -> io::Result<String> {
    let mut text: *mut u16 = null_mut();
    // SAFETY: `sid` is a valid SID copied from a token; `text` is freed with LocalFree.
    if unsafe { ConvertSidToStringSidW(sid.as_ptr() as *mut c_void, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut len = 0;
    // SAFETY: a NUL-terminated string from ConvertSidToStringSidW.
    while unsafe { *text.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` UTF-16 units precede the terminator.
    let out = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
    // SAFETY: allocated by ConvertSidToStringSidW.
    unsafe { LocalFree(text as *mut c_void) };
    Ok(out)
}

/// The security descriptor string for the pipe: owner-only, protected.
pub fn owner_only_sddl(user_sid: &str) -> String {
    format!("O:{user_sid}D:P(A;;GA;;;{user_sid})")
}

struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(self.0) };
    }
}

fn descriptor(sddl: &str) -> io::Result<Descriptor> {
    let text = wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `text` is NUL-terminated; `sd` is freed by Descriptor's Drop.
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Descriptor(sd))
}

fn event() -> io::Result<Owned> {
    // SAFETY: an unnamed manual-reset event.
    let handle = unsafe { CreateEventW(null(), 1, 0, null()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(Owned(handle))
}

/// Waits for an overlapped operation that may have completed already.
fn finish(pipe: HANDLE, ok: i32, overlapped: &OVERLAPPED) -> io::Result<u32> {
    // SAFETY: reads the calling thread's last error.
    if ok == 0 && unsafe { GetLastError() } != ERROR_IO_PENDING {
        return Err(io::Error::last_os_error());
    }
    let mut done = 0u32;
    // SAFETY: `overlapped` belongs to an operation started on `pipe`; wait = TRUE.
    if unsafe { GetOverlappedResult(pipe, overlapped, &mut done, 1) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(done)
}

struct Pipe(Arc<Owned>);

impl io::Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let signal = event()?;
        // SAFETY: OVERLAPPED is plain data; zeroed is its initial state.
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = signal.0;
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: `buf` and `overlapped` outlive the operation, which `finish` waits for.
        let ok = unsafe { ReadFile(self.0 .0, buf.as_mut_ptr(), len, null_mut(), &mut overlapped) };
        match finish(self.0 .0, ok, &overlapped) {
            Ok(n) => Ok(n as usize),
            Err(e) if e.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => Ok(0),
            Err(e) => Err(e),
        }
    }
}

impl ClientWriter for Pipe {
    fn write_all_bytes(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let signal = event()?;
            // SAFETY: as in `read`.
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            overlapped.hEvent = signal.0;
            let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
            // SAFETY: `bytes` and `overlapped` outlive the operation.
            let ok = unsafe { WriteFile(self.0 .0, bytes.as_ptr(), len, null_mut(), &mut overlapped) };
            let written = finish(self.0 .0, ok, &overlapped)? as usize;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            bytes = &bytes[written..];
        }
        Ok(())
    }

    fn shutdown(&mut self) {
        // SAFETY: cancels this handle's pending I/O (the reader then sees an error) and disconnects.
        unsafe {
            CancelIoEx(self.0 .0, null());
            DisconnectNamedPipe(self.0 .0);
        }
    }
}

fn client_peer(pipe: HANDLE) -> io::Result<(Peer, Vec<u8>)> {
    let mut pid = 0u32;
    // SAFETY: `pipe` is a connected server end.
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: plain query; closed by Owned.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    let process = Owned(process);
    let sid = process_sid(process.0)?;
    let mut name = vec![0u16; 1024];
    let mut size = name.len() as u32;
    // SAFETY: `name` holds `size` UTF-16 units.
    let exe = (unsafe { QueryFullProcessImageNameW(process.0, PROCESS_NAME_WIN32, name.as_mut_ptr(), &mut size) } != 0)
        .then(|| String::from_utf16_lossy(&name[..size as usize]));
    Ok((
        Peer {
            uid: None,
            pid: Some(pid),
            exe,
        },
        sid,
    ))
}

pub fn serve<W: io::Write + Send + 'static>(endpoint: &Path, hub: Arc<Hub<W>>) -> io::Result<()> {
    let name = endpoint.to_str().ok_or_else(|| io::Error::other("pipe name isn't valid text"))?;
    if !name.starts_with(r"\\.\pipe\") {
        return Err(io::Error::other("not a local pipe name"));
    }
    // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no closing.
    let own_sid = process_sid(unsafe { GetCurrentProcess() })?;
    let sd = descriptor(&owner_only_sddl(&sid_string(&own_sid)?))?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let wide_name = wide(name);
    let mut first = true;
    loop {
        let flags = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
        // SAFETY: valid name and attributes; the handle is owned below.
        let handle = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                flags,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                BUFFER,
                BUFFER,
                0,
                &attributes,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            // The first instance failing means the name is taken: fail closed.
            return Err(io::Error::last_os_error());
        }
        let pipe = Arc::new(Owned(handle));
        if first {
            hub.send(&Up::Ready);
            first = false;
        }
        let signal = event()?;
        // SAFETY: as in `Pipe::read`.
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = signal.0;
        // SAFETY: `overlapped` outlives the wait in `finish`.
        let ok = unsafe { ConnectNamedPipe(pipe.0, &mut overlapped) };
        // SAFETY: reads the calling thread's last error.
        let connected = if ok == 0 && unsafe { GetLastError() } == ERROR_PIPE_CONNECTED {
            Ok(0)
        } else {
            finish(pipe.0, ok, &overlapped)
        };
        if connected.is_err() {
            continue;
        }
        let refuse = |peer: &Peer, reason: &str| {
            hub.send(&Up::Refused { peer, reason });
            // SAFETY: disconnects the refused client; the handle closes when `pipe` drops.
            unsafe { DisconnectNamedPipe(pipe.0) };
        };
        let (peer, sid) = match client_peer(pipe.0) {
            Ok(found) => found,
            Err(_) => {
                refuse(&Peer::default(), "no_credentials");
                continue;
            }
        };
        if sid != own_sid {
            refuse(&peer, "other_user");
            continue;
        }
        let Some(id) = hub.admit() else {
            refuse(&peer, "too_many_connections");
            continue;
        };
        hub.opened(id, &peer, Box::new(Pipe(pipe.clone())));
        let hub = hub.clone();
        std::thread::spawn(move || pump_client(&hub, id, Pipe(pipe)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_descriptor_grants_only_the_owner() {
        assert_eq!(
            owner_only_sddl("S-1-5-21-1-2-3-1001"),
            "O:S-1-5-21-1-2-3-1001D:P(A;;GA;;;S-1-5-21-1-2-3-1001)"
        );
    }
}
