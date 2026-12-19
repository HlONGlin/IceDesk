use super::*;
#[test]
fn directory_boundary_and_windows_prefixes() {
    assert!(in_dir(r"\\?\C:\应用\Bin\..\Tool.EXE", "c:/应用/"));
    assert!(!in_dir(r"C:\AppsBackup\a.exe", r"C:\Apps"));
    assert!(!in_dir(r"C:\Apps\..\Other\a.exe", r"C:\Apps"));
    assert!(!in_dir(r"C:\Apps\a.exe", ""));
    assert_eq!(
        normalize_path(r"\\?\UNC\Host\Share\.\Tool.EXE"),
        r"\\host\share\tool.exe"
    );
    assert!(in_dir(r"\\host\share\工具.exe", r"\\Host\Share\"));
}
#[test]
fn ranking_and_ambiguity() {
    let local = "127.0.0.1:1234".parse().unwrap();
    let peer = "127.0.0.1:8080".parse().unwrap();
    let flow = FlowTuple::new(
        Network::Tcp,
        "[::ffff:127.0.0.1]:1234".parse().unwrap(),
        Some(peer),
    );
    let exact = Row {
        local,
        peer: Some(peer),
        pid: 1,
    };
    let wild = Row {
        local: "0.0.0.0:1234".parse().unwrap(),
        pid: 2,
        ..exact
    };
    let other = Row {
        peer: Some("127.0.0.1:8081".parse().unwrap()),
        pid: 3,
        ..exact
    };
    assert_eq!(flow.owner(&[other]), Err(Lookup::NotFound));
    assert_eq!(flow.owner(&[wild, other, exact]), Ok(1));
    assert_eq!(flow.owner(&[exact, wild, other]), Ok(1));
    assert_eq!(flow.owner(&[wild]), Ok(2));
    assert_eq!(
        FlowTuple::new(Network::Tcp, local, None).owner(&[exact, other]),
        Err(Lookup::Ambiguous)
    );
    let udp = FlowTuple::new(Network::Udp, local, Some(peer));
    assert_eq!(udp.owner(&[exact, other]), Err(Lookup::Ambiguous));
    assert_eq!(
        udp.owner(&[wild, Row { pid: 4, ..wild }, exact, exact]),
        Ok(1)
    );
}
#[test]
fn ipv6_scope_is_preserved() {
    let local = "[fe80::1%2]:333".parse().unwrap();
    let row = Row {
        local,
        peer: None,
        pid: 22,
    };
    assert_eq!(
        FlowTuple::new(Network::Udp, local, None).owner(&[row]),
        Ok(22)
    );
    assert_eq!(
        FlowTuple::new(Network::Udp, "[fe80::1%3]:333".parse().unwrap(), None).owner(&[row]),
        Err(Lookup::NotFound)
    );
}
#[cfg(windows)]
#[tokio::test]
async fn live_tcp_and_udp() {
    use std::net::{TcpListener, TcpStream, UdpSocket};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = listener.local_addr().unwrap();
    let client = TcpStream::connect(peer).unwrap();
    let _accepted = listener.accept().unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    for (network, local) in [
        (Network::Tcp, client.local_addr().unwrap()),
        (Network::Udp, udp.local_addr().unwrap()),
    ] {
        let (first, _) = identify(network, local, Some(peer), false).await;
        let Lookup::Found(i) = first else {
            panic!("missing owner {first:?}")
        };
        assert_eq!(i.pid, std::process::id());
        assert!(i.ancestors.is_empty());
        assert_eq!(
            normalize_path(&i.path),
            normalize_path(&std::env::current_exe().unwrap().to_string_lossy())
        );
        let (again, hit) = identify(network, local, Some(peer), false).await;
        assert_eq!(again, Lookup::Found(i));
        assert!(hit);
    }
}
#[cfg(all(test, windows))]
mod legacy {
    use std::{
        net::{TcpListener, TcpStream},
        path::Path,
    };

    use crate::process::{lookup_process_name, lookup_process_path};
    use crate::types::Network;

    #[test]
    fn looks_up_the_process_owning_a_local_tcp_port() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        let process_name = lookup_process_name(Network::Tcp, client.local_addr().unwrap()).unwrap();
        let current = std::env::current_exe().unwrap();
        let image = lookup_process_path(Network::Tcp, client.local_addr().unwrap()).unwrap();
        assert!(image.eq_ignore_ascii_case(&current.to_string_lossy()));
        assert_eq!(
            process_name,
            Path::new(&current).file_name().unwrap().to_string_lossy()
        );
    }
}
