use std::{
    io,
    net::{SocketAddr, UdpSocket},
    num::NonZeroU32,
    time::Duration,
};

use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::net::{TcpSocket, TcpStream};

pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) fn canonical_addr(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(address, |ip| (ip, v6.port()).into()),
        SocketAddr::V4(_) => address,
    }
}

pub(super) async fn connect_tcp(
    address: SocketAddr,
    interface: Option<NonZeroU32>,
) -> io::Result<TcpStream> {
    let address = canonical_addr(address);
    let socket = create(address, Type::STREAM, Protocol::TCP, interface)?;
    socket.set_tcp_keepalive(
        &TcpKeepalive::new()
            .with_time(Duration::from_secs(30))
            .with_interval(Duration::from_secs(10)),
    )?;
    let socket = TcpSocket::from_std_stream(socket.into());
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, socket.connect(address)).await??;
    stream.set_nodelay(true)?;
    Ok(stream)
}

pub(super) fn bind_udp(
    address: SocketAddr,
    interface: Option<NonZeroU32>,
) -> io::Result<UdpSocket> {
    let socket = create(address, Type::DGRAM, Protocol::UDP, interface)?;
    if socket.set_recv_buffer_size(8 * 1024 * 1024).is_err() {
        let _ = socket.set_recv_buffer_size(4 * 1024 * 1024);
    }
    if socket.set_send_buffer_size(8 * 1024 * 1024).is_err() {
        let _ = socket.set_send_buffer_size(4 * 1024 * 1024);
    }
    socket.bind(&address.into())?;
    Ok(socket.into())
}

fn create(
    address: SocketAddr,
    kind: Type,
    protocol: Protocol,
    interface: Option<NonZeroU32>,
) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(address), kind, Some(protocol))?;
    #[cfg(target_os = "android")]
    crate::socket_protector::protect(&socket)?;
    if address.is_ipv6() {
        // Each socket uses the outgoing filter for its own address family.
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    #[cfg(windows)]
    if let Some(index) = interface {
        bind_interface(&socket, address, index)?;
    }
    #[cfg(not(windows))]
    let _ = interface;
    Ok(socket)
}

#[cfg(windows)]
fn interface_option(address: SocketAddr) -> (i32, i32) {
    use windows_sys::Win32::Networking::WinSock::{
        IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF,
    };

    if address.is_ipv4() {
        (IPPROTO_IP, IP_UNICAST_IF)
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF)
    }
}

#[cfg(windows)]
fn bind_interface(socket: &Socket, address: SocketAddr, index: NonZeroU32) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{setsockopt, WSAGetLastError, SOCKET_ERROR};

    let (level, option) = interface_option(address);
    // Winsock takes IPv4 indices in network byte order and IPv6 indices in host order.
    let index = if address.is_ipv4() {
        index.get().to_be()
    } else {
        index.get()
    };
    // SAFETY: The socket owns a live Winsock handle and index supplies the requested DWORD.
    let status = unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            level,
            option,
            (&raw const index).cast(),
            4,
        )
    };
    if status == SOCKET_ERROR {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::{
        net::{TcpListener, UdpSocket},
        time::timeout,
    };

    use super::*;

    async fn loopback(address: SocketAddr, interface: Option<NonZeroU32>) {
        timeout(Duration::from_secs(3), async {
            let listener = TcpListener::bind(address).await.unwrap();
            let client = connect_tcp(listener.local_addr().unwrap(), interface)
                .await
                .unwrap();
            assert!(client.nodelay().unwrap());
            assert!(socket2::SockRef::from(&client).keepalive().unwrap());
            let (_, source) = listener.accept().await.unwrap();
            assert_eq!(source, client.local_addr().unwrap());

            let receiver = UdpSocket::bind(address).await.unwrap();
            let sender = UdpSocket::from_std(bind_udp(address, interface).unwrap()).unwrap();
            sender
                .send_to(b"probe", receiver.local_addr().unwrap())
                .await
                .unwrap();
            let mut packet = [0; 5];
            let (len, source) = receiver.recv_from(&mut packet).await.unwrap();
            assert_eq!((len, source), (packet.len(), sender.local_addr().unwrap()));
            assert_eq!(&packet, b"probe");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn unbound_interface_permits_loopback_tcp_and_udp() {
        loopback("127.0.0.1:0".parse().unwrap(), None).await;
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_sets_the_outgoing_ipv4_and_ipv6_interfaces() {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::{
            NetworkManagement::IpHelper::GetBestInterfaceEx, Networking::WinSock::getsockopt,
        };

        for address in ["127.0.0.1:0", "[::1]:0"] {
            let address: SocketAddr = address.parse().unwrap();
            let raw_address = socket2::SockAddr::from(address);
            let mut index = 0;
            // SAFETY: raw_address is a live sockaddr and index is writable.
            let status = unsafe { GetBestInterfaceEx(raw_address.as_ptr().cast(), &mut index) };
            assert_eq!(status, 0);
            let interface = NonZeroU32::new(index).unwrap();
            for (kind, protocol) in [(Type::STREAM, Protocol::TCP), (Type::DGRAM, Protocol::UDP)] {
                let socket = create(address, kind, protocol, Some(interface)).unwrap();
                let (level, option) = interface_option(address);
                let mut actual = 0u32;
                let mut length = 4;
                // SAFETY: actual has length bytes of storage for the Winsock DWORD.
                let status = unsafe {
                    getsockopt(
                        socket.as_raw_socket() as _,
                        level,
                        option,
                        (&raw mut actual).cast(),
                        &mut length,
                    )
                };
                assert_eq!((status, length, actual), (0, 4, index));
            }
            loopback(address, Some(interface)).await;

            let invalid = NonZeroU32::new(0x00ff_ffff);
            assert!(bind_udp(address, invalid).is_err());
            let listener = TcpListener::bind(address).await.unwrap();
            assert!(connect_tcp(listener.local_addr().unwrap(), invalid)
                .await
                .is_err());
        }
    }
}
