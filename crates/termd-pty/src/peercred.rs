//! Safe `SO_PEERCRED` extraction and peer allowlist policy for Unix sockets.

use crate::PtyError;
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use std::os::unix::net::UnixStream as StdUnixStream;

/// Kernel-verified identity of a connected Unix domain socket peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub uid: u32,
    pub gid: u32,
    pub pid: i32,
}

/// Allowlist policy restricting which local UID/GID peers may connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPolicy {
    allowed_uids: Vec<u32>,
    allowed_gids: Vec<u32>,
}

impl PeerPolicy {
    /// Creates a policy permitting any peer whose UID is in `allowed_uids`
    /// OR whose primary GID is in `allowed_gids`. An empty policy fails closed.
    #[must_use]
    pub fn new(allowed_uids: Vec<u32>, allowed_gids: Vec<u32>) -> Self {
        Self {
            allowed_uids,
            allowed_gids,
        }
    }

    /// Policy allowing only the current effective UID (useful for tests/dev).
    #[must_use]
    pub fn current_uid_only() -> Self {
        let uid = nix::unistd::geteuid().as_raw();
        Self {
            allowed_uids: vec![uid],
            allowed_gids: Vec::new(),
        }
    }

    /// Checks whether `cred` is authorized under this policy.
    pub fn check(&self, cred: PeerCred) -> Result<(), PtyError> {
        let uid_ok = self.allowed_uids.contains(&cred.uid);
        let gid_ok = self.allowed_gids.contains(&cred.gid);
        if uid_ok || gid_ok {
            Ok(())
        } else {
            Err(PtyError::PeerDenied {
                uid: cred.uid,
                gid: cred.gid,
                pid: cred.pid,
            })
        }
    }
}

/// Extracts kernel-verified `SO_PEERCRED` from a Tokio Unix stream.
pub fn peer_cred_tokio(stream: &tokio::net::UnixStream) -> Result<PeerCred, PtyError> {
    let cred = stream.peer_cred()?;
    Ok(PeerCred {
        uid: cred.uid(),
        gid: cred.gid(),
        pid: cred.pid().unwrap_or(0),
    })
}

/// Extracts kernel-verified `SO_PEERCRED` from a blocking `std` Unix stream.
pub fn peer_cred_std(stream: &StdUnixStream) -> Result<PeerCred, PtyError> {
    let cred = getsockopt(stream, PeerCredentials)?;
    Ok(PeerCred {
        uid: cred.uid(),
        gid: cred.gid(),
        pid: cred.pid(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_and_checks_peer_credentials() {
        let (a, _b) = StdUnixStream::pair().expect("pair");
        let cred = peer_cred_std(&a).expect("peercred");
        assert_eq!(cred.uid, nix::unistd::geteuid().as_raw());
        assert_eq!(cred.pid, std::process::id() as i32);

        let allow_self = PeerPolicy::current_uid_only();
        assert!(allow_self.check(cred).is_ok());

        let fail_closed = PeerPolicy::new(vec![], vec![]);
        assert!(matches!(
            fail_closed.check(cred),
            Err(PtyError::PeerDenied { .. })
        ));
    }
}
