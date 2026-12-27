//! Ownership of local socket endpoints. Async callers should use identify.
use crate::types::Network;
use std::net::SocketAddr;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::live_ancestors;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    pub pid: u32,
    #[cfg(windows)]
    pub created: u64,
    pub path: String,
    /// Verified live parents, starting with the immediate parent.
    pub ancestors: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Lookup {
    Found(Identity),
    NotFound,
    AccessDenied,
    Ambiguous,
}

/// The flag reports reuse of a socket table or verified process image.
/// For TCP, remote is the actual socket peer, including the local proxy
/// listener for explicit proxy clients. UDP tables have no peer column.
pub(crate) async fn identify(
    network: Network,
    source: SocketAddr,
    remote: Option<SocketAddr>,
    children: bool,
) -> (Lookup, bool) {
    #[cfg(windows)]
    {
        static LIMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
        let Ok(permit) = LIMIT.acquire().await else {
            return (Lookup::NotFound, false);
        };
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            windows::lookup(FlowTuple::new(network, source, remote), children)
        })
        .await
        .unwrap_or((Lookup::NotFound, false))
    }
    #[cfg(not(windows))]
    {
        let _ = (network, source, remote, children);
        (Lookup::NotFound, false)
    }
}

/// Only return verified owners. Ambiguous endpoints must never trigger a targeted close.
pub async fn connection_owner(
    network: Network,
    source: SocketAddr,
    children: bool,
) -> Option<(u32, String, Vec<String>)> {
    match identify(network, source, None, children).await.0 {
        Lookup::Found(identity) => Some((identity.pid, identity.path, identity.ancestors)),
        _ => None,
    }
}

pub fn lookup_process_name(network: Network, source: SocketAddr) -> Option<String> {
    lookup_process_path(network, source).and_then(|p| {
        p.rsplit(['\\', '/'])
            .next()
            .filter(|n| !n.is_empty())
            .map(str::to_owned)
    })
}
pub fn lookup_process_path(network: Network, source: SocketAddr) -> Option<String> {
    #[cfg(windows)]
    if let Lookup::Found(i) = windows::lookup(FlowTuple::new(network, source, None), false).0 {
        return Some(i.path);
    }
    #[cfg(not(windows))]
    let _ = (network, source);
    None
}

/// Lexical comparison only. Never open user-specified paths on the routing thread.
pub(crate) fn normalize_path(path: &str) -> String {
    let p = path.replace('/', "\\").to_lowercase();
    let p = p
        .strip_prefix(r"\\?\")
        .or_else(|| p.strip_prefix(r"\??\"))
        .map(|s| {
            if let Some(rest) = s.strip_prefix(r"unc\") {
                format!(r"\\{rest}")
            } else {
                s.to_owned()
            }
        })
        .unwrap_or(p);
    let unc = p.starts_with(r"\\");
    let rooted = p.starts_with('\\') || p.as_bytes().get(1..3) == Some(b":\\");
    let floor = if unc {
        2
    } else if p.as_bytes().get(1) == Some(&b':') {
        1
    } else {
        0
    };
    let mut parts = Vec::new();
    for c in p.split('\\') {
        match c {
            "" | "." => {}
            ".." if parts.len() > floor && parts.last() != Some(&"..") => {
                parts.pop();
            }
            ".." if rooted => {}
            _ => parts.push(c),
        }
    }
    let prefix = if unc {
        r"\\"
    } else if p.starts_with('\\') {
        r"\"
    } else {
        ""
    };
    format!("{prefix}{}", parts.join("\\"))
}
pub(crate) fn in_dir(path: &str, dir: &str) -> bool {
    let d = normalize_path(dir);
    !d.is_empty()
        && normalize_path(path)
            .strip_prefix(&d)
            .is_some_and(|tail| tail.starts_with('\\') && tail.len() > 1)
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy)]
struct FlowTuple {
    network: Network,
    source: SocketAddr,
    remote: Option<SocketAddr>,
}
#[cfg(any(windows, test))]
fn canonical(addr: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v) = addr {
        if let Some(ip) = v.ip().to_ipv4_mapped() {
            return SocketAddr::new(ip.into(), v.port());
        }
        return std::net::SocketAddrV6::new(*v.ip(), v.port(), 0, v.scope_id()).into();
    }
    addr
}
#[cfg(any(windows, test))]
#[derive(Clone, Copy)]
struct Row {
    local: SocketAddr,
    peer: Option<SocketAddr>,
    pid: u32,
}
#[cfg(any(windows, test))]
impl FlowTuple {
    fn new(network: Network, source: SocketAddr, remote: Option<SocketAddr>) -> Self {
        Self {
            network,
            source: canonical(source),
            remote: remote.map(canonical),
        }
    }
    fn owner(self, rows: &[Row]) -> Result<u32, Lookup> {
        let mut best = None;
        let mut ambiguous = false;
        for row in rows {
            let local = canonical(row.local);
            if row.pid == 0
                || local.port() != self.source.port()
                || local.is_ipv4() != self.source.is_ipv4()
            {
                continue;
            }
            let exact = local == self.source;
            if !exact && !local.ip().is_unspecified() {
                continue;
            }
            if self.network == Network::Tcp {
                if let Some(peer) = self.remote {
                    if row.peer.map(canonical) != Some(peer) {
                        continue;
                    }
                }
            }
            match best {
                Some((true, _)) if !exact => continue,
                Some((rank, pid)) if rank == exact => ambiguous |= pid != row.pid,
                _ => {
                    best = Some((exact, row.pid));
                    ambiguous = false;
                }
            }
        }
        if ambiguous {
            Err(Lookup::Ambiguous)
        } else {
            best.map(|(_, pid)| pid).ok_or(Lookup::NotFound)
        }
    }
}
#[cfg(test)]
mod tests;
