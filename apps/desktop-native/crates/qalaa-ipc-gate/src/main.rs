//! qalaa-ipc-gate: the listening end of qalaa-ipc, started by the Qalaa
//! service with `--endpoint <socket path | pipe name>`.
//!
//! - Unix: the connecting process's uid is read from the kernel (SO_PEERCRED,
//!   getpeereid) and must equal this process's.
//! - Windows: the pipe is created with an owner-only DACL, as the first
//!   instance of its name, refusing remote clients; each client's token user
//!   must equal this process's.
//!
//! Anything else is closed before it can send a line. Accepted connections are
//! relayed to the service over stdin/stdout (see relay.rs), labelled with the
//! verified caller, so the service can authorise sensitive requests.

mod relay;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::io::{self, BufReader};
use std::path::PathBuf;

fn endpoint_from_args(args: &[String]) -> Result<PathBuf, String> {
    match args {
        [flag, value] if flag == "--endpoint" && !value.is_empty() && !value.contains('\0') => Ok(PathBuf::from(value)),
        _ => Err("usage: qalaa-ipc-gate --endpoint <socket path or pipe name>".into()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let endpoint = match endpoint_from_args(&args) {
        Ok(e) => e,
        Err(usage) => {
            eprintln!("{usage}");
            std::process::exit(2);
        }
    };
    let hub = relay::Hub::new(io::stdout());
    {
        let hub = hub.clone();
        let endpoint = endpoint.clone();
        // The service's messages. When it goes away, so does the listener.
        std::thread::spawn(move || {
            hub.serve_down(BufReader::new(io::stdin()));
            #[cfg(unix)]
            let _ = std::fs::remove_file(&endpoint);
            #[cfg(windows)]
            let _ = &endpoint;
            std::process::exit(0);
        });
    }
    #[cfg(unix)]
    let result = unix::serve(&endpoint, hub);
    #[cfg(windows)]
    let result = windows::serve(&endpoint, hub);
    if let Err(error) = result {
        eprintln!("qalaa-ipc-gate: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_exactly_one_endpoint() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(
            endpoint_from_args(&s(&["--endpoint", "/run/user/1000/qalaa/daemon.sock"])),
            Ok(PathBuf::from("/run/user/1000/qalaa/daemon.sock"))
        );
        assert!(endpoint_from_args(&s(&[])).is_err());
        assert!(endpoint_from_args(&s(&["--endpoint"])).is_err());
        assert!(endpoint_from_args(&s(&["--endpoint", ""])).is_err());
        assert!(endpoint_from_args(&s(&["--endpoint", "a", "extra"])).is_err());
    }
}
