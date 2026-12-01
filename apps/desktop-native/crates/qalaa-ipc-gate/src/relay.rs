//! The relay between client connections and the Qalaa service, over this
//! process's stdin and stdout as newline-delimited JSON.
//!
//! Gate to service:
//! - `{"t":"ready"}` once the endpoint exists;
//! - `{"t":"open","c":N,"uid":..,"pid":..,"exe":..}` for a client whose peer credentials passed;
//! - `{"t":"line","c":N,"d":"..."}` for each line it sends;
//! - `{"t":"close","c":N}` when it goes away;
//! - `{"t":"refused","uid":..,"pid":..,"reason":".."}` for a connection that was turned away.
//!
//! Service to gate: `{"t":"line","c":N,"d":"..."}` and `{"t":"close","c":N}`.
//! When the service's end of stdin closes, the gate exits: no service, no listener.

use std::collections::HashMap;
use std::io::{self, BufRead, Read, Write};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

/// Longest line a client may send (the service's own limit).
pub const MAX_LINE_BYTES: usize = 256 * 1024;
/// Client connections at once.
pub const MAX_CONNECTIONS: usize = 64;

/// What the operating system says about the process at the other end.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Peer {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "t", rename_all = "lowercase")]
pub enum Up<'a> {
    Ready,
    Open {
        c: u64,
        #[serde(flatten)]
        peer: &'a Peer,
    },
    Line {
        c: u64,
        d: &'a str,
    },
    Close {
        c: u64,
    },
    Refused {
        #[serde(flatten)]
        peer: &'a Peer,
        reason: &'a str,
    },
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "t", rename_all = "lowercase", deny_unknown_fields)]
pub enum Down {
    Line { c: u64, d: String },
    Close { c: u64 },
}

/// The writing half of a client connection.
pub trait ClientWriter: Send {
    fn write_all_bytes(&mut self, bytes: &[u8]) -> io::Result<()>;
    /// Ends the connection; the reader sees end of file or an error.
    fn shutdown(&mut self);
}

pub struct Hub<W: Write + Send> {
    up: Mutex<W>,
    clients: Mutex<HashMap<u64, Box<dyn ClientWriter>>>,
    next: AtomicU64,
    open: AtomicUsize,
}

impl<W: Write + Send> Hub<W> {
    pub fn new(up: W) -> Arc<Self> {
        Arc::new(Self {
            up: Mutex::new(up),
            clients: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
            open: AtomicUsize::new(0),
        })
    }

    pub fn send(&self, message: &Up<'_>) {
        let Ok(mut line) = serde_json::to_vec(message) else { return };
        line.push(b'\n');
        if let Ok(mut up) = self.up.lock() {
            // A failed write means the service is gone; stdin will close too and end the process.
            let _ = up.write_all(&line).and_then(|()| up.flush());
        }
    }

    /// Reserves a slot, or None when the connection limit is reached.
    pub fn admit(&self) -> Option<u64> {
        let open = self.open.fetch_add(1, Ordering::SeqCst);
        if open >= MAX_CONNECTIONS {
            self.open.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(self.next.fetch_add(1, Ordering::SeqCst))
    }

    /// Registers a verified client and tells the service about it.
    pub fn opened(&self, id: u64, peer: &Peer, writer: Box<dyn ClientWriter>) {
        if let Ok(mut clients) = self.clients.lock() {
            clients.insert(id, writer);
        }
        self.send(&Up::Open { c: id, peer });
    }

    /// The client is gone (or was refused after admit): frees its slot once.
    pub fn closed(&self, id: u64, announce: bool) {
        let removed = self.clients.lock().ok().and_then(|mut c| c.remove(&id));
        if let Some(mut writer) = removed {
            writer.shutdown();
        }
        self.open.fetch_sub(1, Ordering::SeqCst);
        if announce {
            self.send(&Up::Close { c: id });
        }
    }

    /// Applies one message from the service.
    pub fn down(&self, message: Down) {
        match message {
            Down::Line { c, d } => {
                if d.contains('\n') {
                    self.shut(c);
                    return;
                }
                let failed = match self.clients.lock() {
                    Ok(mut clients) => match clients.get_mut(&c) {
                        Some(w) => {
                            let mut bytes = d.into_bytes();
                            bytes.push(b'\n');
                            w.write_all_bytes(&bytes).is_err()
                        }
                        None => false,
                    },
                    Err(_) => false,
                };
                if failed {
                    self.shut(c);
                }
            }
            Down::Close { c } => self.shut(c),
        }
    }

    fn shut(&self, id: u64) {
        if let Ok(mut clients) = self.clients.lock() {
            if let Some(w) = clients.get_mut(&id) {
                w.shutdown();
            }
        }
    }

    /// Reads the service's messages until stdin closes. Malformed lines are ignored.
    pub fn serve_down<R: BufRead>(&self, input: R) {
        for line in input.lines() {
            let Ok(line) = line else { break };
            if let Ok(message) = serde_json::from_str::<Down>(&line) {
                self.down(message);
            }
        }
    }
}

/// Reads a client's lines and forwards them until it disconnects, sends a line
/// over the limit, or sends bytes that aren't UTF-8.
pub fn pump_client<R: Read, W: Write + Send>(hub: &Hub<W>, id: u64, mut reader: R) {
    let mut pending: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        pending.extend_from_slice(&chunk[..n]);
        while let Some(at) = pending.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = pending.drain(..=at).collect();
            let Ok(text) = std::str::from_utf8(&line[..line.len() - 1]) else {
                hub.closed(id, true);
                return;
            };
            let text = text.trim_end_matches('\r');
            if !text.trim().is_empty() {
                hub.send(&Up::Line { c: id, d: text });
            }
        }
        if pending.len() > MAX_LINE_BYTES {
            break;
        }
    }
    hub.closed(id, true);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);
    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().map_err(|_| io::ErrorKind::Other)?.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Sink {
        fn lines(&self) -> Vec<serde_json::Value> {
            let bytes = self.0.lock().map(|b| b.clone()).unwrap_or_default();
            String::from_utf8_lossy(&bytes)
                .lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect()
        }
    }
    struct Client(Sink, Arc<Mutex<bool>>);
    impl ClientWriter for Client {
        fn write_all_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
            self.0.write_all(bytes)
        }
        fn shutdown(&mut self) {
            if let Ok(mut s) = self.1.lock() {
                *s = true;
            }
        }
    }

    #[test]
    fn forwards_lines_both_ways_and_announces_open_and_close() {
        let up = Sink::default();
        let hub = Hub::new(up.clone());
        let id = hub.admit().expect("slot");
        let to_client = Sink::default();
        let shut = Arc::new(Mutex::new(false));
        hub.opened(
            id,
            &Peer {
                uid: Some(1000),
                pid: Some(42),
                exe: None,
            },
            Box::new(Client(to_client.clone(), shut.clone())),
        );
        hub.serve_down(Cursor::new(format!(
            "{{\"t\":\"line\",\"c\":{id},\"d\":\"{{\\\"id\\\":1}}\"}}\nnot json\n{{\"t\":\"bogus\"}}\n"
        )));
        assert_eq!(
            String::from_utf8_lossy(&to_client.0.lock().map(|b| b.clone()).unwrap_or_default()),
            "{\"id\":1}\n"
        );
        pump_client(&hub, id, Cursor::new(b"{\"id\":1,\"method\":\"hello\"}\r\n\n{\"id\":2}\n".to_vec()));
        let lines = up.lines();
        assert_eq!(lines[0], serde_json::json!({"t":"open","c":id,"uid":1000,"pid":42}));
        assert_eq!(
            lines[1],
            serde_json::json!({"t":"line","c":id,"d":"{\"id\":1,\"method\":\"hello\"}"})
        );
        assert_eq!(lines[2], serde_json::json!({"t":"line","c":id,"d":"{\"id\":2}"}));
        assert_eq!(lines[3], serde_json::json!({"t":"close","c":id}));
        assert!(shut.lock().map(|s| *s).unwrap_or(false));
    }

    #[test]
    fn a_line_over_the_limit_or_not_utf8_ends_the_connection() {
        let up = Sink::default();
        let hub = Hub::new(up.clone());
        let id = hub.admit().expect("slot");
        pump_client(&hub, id, Cursor::new(vec![b'a'; MAX_LINE_BYTES + 10]));
        assert_eq!(up.lines(), vec![serde_json::json!({"t":"close","c":id})]);
        let id2 = hub.admit().expect("slot");
        pump_client(&hub, id2, Cursor::new(vec![0xff, 0xfe, b'\n', b'{', b'}', b'\n']));
        assert_eq!(up.lines().len(), 2, "nothing forwarded from the bad connection");
    }

    #[test]
    fn the_connection_limit_holds_and_slots_are_freed() {
        let hub = Hub::new(Sink::default());
        let ids: Vec<u64> = (0..MAX_CONNECTIONS).filter_map(|_| hub.admit()).collect();
        assert_eq!(ids.len(), MAX_CONNECTIONS);
        assert!(hub.admit().is_none());
        hub.closed(ids[0], false);
        assert!(hub.admit().is_some());
    }

    #[test]
    fn the_service_cannot_inject_a_second_line() {
        let hub = Hub::new(Sink::default());
        let id = hub.admit().expect("slot");
        let to_client = Sink::default();
        let shut = Arc::new(Mutex::new(false));
        hub.opened(id, &Peer::default(), Box::new(Client(to_client.clone(), shut.clone())));
        hub.down(Down::Line { c: id, d: "a\nb".into() });
        assert!(to_client.0.lock().map(|b| b.is_empty()).unwrap_or(false));
        assert!(shut.lock().map(|s| *s).unwrap_or(false));
    }

    #[test]
    fn refusals_carry_what_is_known_about_the_peer() {
        let up = Sink::default();
        let hub = Hub::new(up.clone());
        hub.send(&Up::Refused {
            peer: &Peer {
                uid: Some(1001),
                pid: Some(7),
                exe: None,
            },
            reason: "other_user",
        });
        assert_eq!(
            up.lines()[0],
            serde_json::json!({"t":"refused","uid":1001,"pid":7,"reason":"other_user"})
        );
    }
}
