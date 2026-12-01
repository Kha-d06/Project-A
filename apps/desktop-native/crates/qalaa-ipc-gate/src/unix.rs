//! Unix: a socket in the service's private folder (mode 0700, checked by the
//! service before the gate starts). Every connection's peer credentials are
//! read from the kernel, and a peer running as another user is closed before a
//! byte is read or written.

use std::io::{self, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;

use crate::relay::{pump_client, ClientWriter, Hub, Peer, Up};

struct Writer(UnixStream);

impl ClientWriter for Writer {
    fn write_all_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0.write_all(bytes)
    }
    fn shutdown(&mut self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

/// The connecting process's user, as the kernel records it.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn peer_of(stream: &UnixStream) -> io::Result<Peer> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` describe a writable ucred, as SO_PEERCRED expects.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(io::Error::last_os_error());
    }
    let pid = u32::try_from(cred.pid).ok().filter(|&p| p > 0);
    let exe = pid
        .and_then(|p| std::fs::read_link(format!("/proc/{p}/exe")).ok())
        .map(|p| p.to_string_lossy().into_owned());
    Ok(Peer {
        uid: Some(cred.uid),
        pid,
        exe,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn peer_of(stream: &UnixStream) -> io::Result<Peer> {
    let mut uid: libc::uid_t = libc::uid_t::MAX;
    let mut gid: libc::gid_t = libc::gid_t::MAX;
    // SAFETY: getpeereid writes the peer's effective uid and gid into the two locals.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Peer {
        uid: Some(uid),
        pid: None,
        exe: None,
    })
}

/// Only the same effective user may connect. Root is not let in either: the
/// service runs as the person, and nothing of theirs needs root to reach it.
pub fn allowed(peer: &Peer, own_uid: u32) -> bool {
    peer.uid == Some(own_uid)
}

pub fn serve<W: Write + Send + 'static>(endpoint: &Path, hub: Arc<Hub<W>>) -> io::Result<()> {
    let listener = UnixListener::bind(endpoint)?;
    std::fs::set_permissions(endpoint, std::fs::Permissions::from_mode(0o600))?;
    // SAFETY: geteuid has no preconditions.
    let own_uid = unsafe { libc::geteuid() };
    hub.send(&Up::Ready);
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let peer = match peer_of(&stream) {
            Ok(peer) => peer,
            Err(_) => {
                hub.send(&Up::Refused {
                    peer: &Peer::default(),
                    reason: "no_credentials",
                });
                continue;
            }
        };
        if !allowed(&peer, own_uid) {
            hub.send(&Up::Refused {
                peer: &peer,
                reason: "other_user",
            });
            continue;
        }
        let Some(id) = hub.admit() else {
            hub.send(&Up::Refused {
                peer: &peer,
                reason: "too_many_connections",
            });
            continue;
        };
        let Ok(writer) = stream.try_clone() else {
            hub.closed(id, false);
            continue;
        };
        hub.opened(id, &peer, Box::new(Writer(writer)));
        let hub = hub.clone();
        std::thread::spawn(move || pump_client(&hub, id, stream));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_this_processs_own_credentials_from_a_socket_pair() {
        let (a, _b) = UnixStream::pair().expect("pair");
        let peer = peer_of(&a).expect("credentials");
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        assert_eq!(peer.uid, Some(me));
        assert!(allowed(&peer, me));
        #[cfg(target_os = "linux")]
        assert_eq!(peer.pid, Some(std::process::id()));
    }

    #[test]
    fn other_users_and_unknown_peers_are_refused() {
        assert!(!allowed(
            &Peer {
                uid: Some(0),
                ..Peer::default()
            },
            1000
        ));
        assert!(!allowed(
            &Peer {
                uid: Some(1001),
                ..Peer::default()
            },
            1000
        ));
        assert!(!allowed(&Peer::default(), 1000));
    }
}
