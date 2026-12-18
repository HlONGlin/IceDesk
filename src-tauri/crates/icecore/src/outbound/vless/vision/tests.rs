use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

use crate::{
    config::{OutboundConfig, TlsConfig},
    outbound::{tests::tls_acceptor, OutboundRegistry},
    traits::{BoxedStream, OutboundResolver},
    types::TargetAddr,
};

use super::*;

const UUID: [u8; 16] = [0x42; 16];

async fn dial(port: u16, destination_port: u16) -> BoxedStream {
    let registry = OutboundRegistry::from_configs(&[OutboundConfig::Vless {
        encryption: None,
        packet_encoding: None,
        smux: None,
        name: "vision".into(),
        server: "127.0.0.1".into(),
        port,
        uuid: "42424242-4242-4242-4242-424242424242".into(),
        flow: Some(FLOW.into()),
        tls: Some(TlsConfig {
            server_name: Some("proxy.test".into()),
            skip_cert_verify: true,
            alpn: vec![],
            reality: None,
            fingerprint: None,
            ..TlsConfig::default()
        }),
        transport: None,
        dialer_proxy: None,
    }])
    .unwrap();
    registry
        .resolve("vision")
        .unwrap()
        .dial_tcp(&TargetAddr::Domain("dest.test".into(), destination_port))
        .await
        .unwrap()
}

async fn expect(io: &mut (impl AsyncRead + Unpin), want: &[u8]) {
    let mut bytes = vec![0; want.len()];
    io.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, want);
}

async fn expect_request(io: &mut (impl AsyncRead + Unpin), port: u16) {
    expect(io, &[0]).await;
    expect(io, &UUID).await;
    expect(io, &[18, 0x0a, 16]).await;
    expect(io, FLOW.as_bytes()).await;
    expect(io, &[1]).await;
    expect(io, &port.to_be_bytes()).await;
    expect(io, b"\x02\x09dest.test").await;
}

fn frame(command: Command, content: &[u8], pad: usize) -> Vec<u8> {
    let mut bytes = vec![command as u8];
    bytes.extend_from_slice(&(content.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&(pad as u16).to_be_bytes());
    bytes.extend_from_slice(content);
    bytes.resize(bytes.len() + pad, 0);
    bytes
}

async fn read_frame(io: &mut (impl AsyncRead + Unpin)) -> (u8, Vec<u8>) {
    let command = io.read_u8().await.unwrap();
    let content = io.read_u16().await.unwrap().into();
    let padding = usize::from(io.read_u16().await.unwrap());
    let mut bytes = vec![0; content];
    io.read_exact(&mut bytes).await.unwrap();
    expect(io, &vec![0; padding]).await;
    (command, bytes)
}

#[tokio::test]
async fn vision_plain_http_ends_uplink_padding_and_reads_fragmented_response() {
    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: dest.test\r\n";
    const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n";
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut io = tls_acceptor()
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            expect_request(&mut io, 80).await;
            expect(&mut io, &UUID).await;
            assert_eq!(
                read_frame(&mut io).await,
                (Command::End as u8, REQUEST.to_vec())
            );
            expect(&mut io, b"\r\n").await;
            let mut response = vec![0, 0];
            response.extend_from_slice(&UUID);
            response.extend(frame(Command::Continue, &RESPONSE[..10], 17));
            response.extend(frame(Command::End, &RESPONSE[10..], 2051));
            for fragment in response.chunks(3) {
                io.write_all(fragment).await.unwrap();
                io.flush().await.unwrap();
            }
            io.write_all(b"po").await.unwrap();
            io.write_all(b"ng").await.unwrap();
            io.flush().await.unwrap();
        });
        let mut client = dial(port, 80).await;
        client.write_all(REQUEST).await.unwrap();
        client.write_all(b"\r\n").await.unwrap();
        client.flush().await.unwrap();
        expect(&mut client, RESPONSE).await;
        expect(&mut client, b"pong").await;
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vision_distinguishes_clean_close_notify_from_a_truncated_frame() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = async {
            let mut replies = vec![vec![], vec![0, 0]];
            for (truncate, command) in [
                (false, Command::Continue),
                (false, Command::End),
                (true, Command::Continue),
            ] {
                let mut reply = vec![0, 0];
                reply.extend_from_slice(&UUID);
                reply.extend(frame(command, b"hi", 7));
                if truncate {
                    reply.pop();
                }
                replies.push(reply);
            }
            for reply in replies {
                let mut io = tls_acceptor()
                    .accept(listener.accept().await.unwrap().0)
                    .await
                    .unwrap();
                expect_request(&mut io, 80).await;
                expect(&mut io, &UUID).await;
                assert_eq!(read_frame(&mut io).await, (Command::Continue as u8, vec![]));
                for part in reply.chunks(3) {
                    io.write_all(part).await.unwrap();
                    io.flush().await.unwrap();
                }
                io.shutdown().await.unwrap();
            }
        };
        let client = async {
            for (payload, truncate) in [
                (false, false),
                (false, false),
                (true, false),
                (true, false),
                (true, true),
            ] {
                let mut io = dial(port, 80).await;
                if payload {
                    expect(&mut io, b"hi").await;
                }
                let mut scratch = [0; 1];
                if truncate {
                    assert_eq!(
                        io.read(&mut scratch).await.unwrap_err().kind(),
                        io::ErrorKind::UnexpectedEof
                    );
                } else {
                    assert_eq!(io.read(&mut scratch).await.unwrap(), 0);
                    assert_eq!(io.read(&mut scratch).await.unwrap(), 0);
                }
            }
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vision_switches_both_directions_at_record_boundaries() {
    use crate::outbound::tls::TlsIo;
    use io::Write as _;

    // TLS 1.3 ServerHello and ApplicationData wire records for the inner stream.
    let mut server_hello = vec![0x16, 3, 3, 0, 50, 2, 0, 0, 46, 3, 3];
    server_hello.extend([7; 32]);
    server_hello.extend([0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
    let app_data = b"\x17\x03\x03\x00\x03abc";
    let expected_hello = server_hello.clone();

    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let raw = TlsIo::new(Box::new(listener.accept().await.unwrap().0), true);
            let mut io = tls_acceptor().accept(raw).await.unwrap();
            expect_request(&mut io, 443).await;
            expect(&mut io, &UUID).await;
            assert_eq!(read_frame(&mut io).await, (0, Vec::new()));
            io.write_all(&[0, 0]).await.unwrap();
            io.write_all(&UUID).await.unwrap();
            for part in server_hello.chunks(7) {
                io.write_all(&frame(Command::Continue, part, 3))
                    .await
                    .unwrap();
            }
            io.flush().await.unwrap();

            assert_eq!(read_frame(&mut io).await, (0, app_data[..6].to_vec()));
            assert_eq!(read_frame(&mut io).await, (2, app_data[6..].to_vec()));
            let (raw, conn) = io.get_mut();
            expect(&mut raw.stream, b"direct uplink").await;
            // Send the last encrypted frame and first raw bytes in one write.
            conn.writer()
                .write_all(&frame(Command::Direct, app_data, 5))
                .unwrap();
            let mut wire = Vec::new();
            while conn.wants_write() {
                conn.write_tls(&mut wire).unwrap();
            }
            wire.extend_from_slice(b"direct downlink");
            raw.stream.write_all(&wire).await.unwrap();
        });
        let mut client = dial(port, 443).await;
        expect(&mut client, &expected_hello).await;
        client.write_all(&app_data[..6]).await.unwrap();
        let mut last = app_data[6..].to_vec();
        last.extend_from_slice(b"direct uplink");
        client.write_all(&last).await.unwrap();
        client.flush().await.unwrap();
        expect(&mut client, app_data).await;
        expect(&mut client, b"direct downlink").await;
        server.await.unwrap();
    })
    .await
    .unwrap();
}
