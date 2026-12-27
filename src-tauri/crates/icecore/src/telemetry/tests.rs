use super::*;
use crate::types::TargetAddr;
use tokio::{
    io::{self, AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

#[test]
fn udp_queue_drops_are_counted_and_warnings_are_limited_by_queue() {
    let telemetry = Telemetry::new();
    let mut logs = telemetry.subscribe_logs();
    for _ in 0..10 {
        telemetry.record_udp_drop(UdpQueue::SocksUpload);
    }
    #[cfg(feature = "tun")]
    telemetry.record_udp_drop(UdpQueue::TunDownload);

    let first = logs.try_recv().unwrap();
    assert_eq!(first.level, "warning");
    assert!(first.message.contains("SOCKS5 upload queue full"));
    #[cfg(feature = "tun")]
    assert!(logs
        .try_recv()
        .unwrap()
        .message
        .contains("TUN download queue full"));
    assert!(matches!(
        logs.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));
    assert_eq!(
        telemetry.udp_drops[UdpQueue::SocksUpload as usize]
            .total
            .load(Relaxed),
        10
    );
}

fn register(telemetry: &Arc<Telemetry>, id: &str) -> Connection {
    telemetry.register(
        &SessionMeta {
            protocol: None,
            id: id.into(),
            network: Network::Tcp,
            inbound: InboundKind::Http,
            source: "127.0.0.1:12345".parse().unwrap(),
            target: TargetAddr::Domain("example.test".into(), 443),
        },
        RouteDecision {
            target: "PROXY".into(),
            rule: "DOMAIN".into(),
            payload: "example.test".into(),
        },
    )
}

#[tokio::test]
async fn counting_stream_updates_global_and_connection_snapshots() {
    let telemetry = Arc::new(Telemetry::new());
    let connection = register(&telemetry, "a");
    let (stream, mut remote) = io::duplex(32);
    let mut stream = CountingStream::new(Box::new(stream), &connection);
    stream.write_all(b"up").await.unwrap();
    remote.write_all(b"down").await.unwrap();
    let mut output = [0; 4];
    stream.read_exact(&mut output).await.unwrap();
    assert_eq!(&output, b"down");

    assert_eq!(telemetry.traffic_snapshot().upload_total, 0);
    assert_eq!(telemetry.traffic_snapshot().download_total, 0);
    stream.flush().await.unwrap();
    remote.shutdown().await.unwrap();
    assert_eq!(
        stream.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    let snapshot = telemetry.traffic_snapshot();
    assert_eq!((snapshot.upload_total, snapshot.download_total), (2, 4));
    let connections = telemetry.connections_snapshot();
    assert_eq!(connections.len(), 1);
    let entry = &connections[0];
    assert_eq!((entry.upload, entry.download), (2, 4));
    assert_eq!(
        (&*entry.id, &*entry.network, &*entry.inbound),
        ("a", "tcp", "HTTP")
    );
    assert_eq!(
        (&*entry.source, &*entry.host, entry.port),
        ("127.0.0.1:12345", "example.test", 443)
    );
    assert_eq!(
        (&*entry.outbound, &*entry.rule, &*entry.rule_payload),
        ("PROXY", "DOMAIN", "example.test")
    );
    assert!(chrono::DateTime::parse_from_rfc3339(&entry.start).is_ok());
    drop(connection);
    assert!(telemetry.connections_snapshot().is_empty());
    assert_eq!(telemetry.traffic_snapshot().download_total, 4);
    assert_eq!(telemetry.outbound_traffic_snapshot()["PROXY"], (2, 4));
    let another = register(&telemetry, "b");
    another.record_upload(3);
    another.record_download(5);
    drop(another);
    assert_eq!(telemetry.outbound_traffic_snapshot()["PROXY"], (5, 9));
}

#[tokio::test]
async fn cancellation_interrupts_bidirectional_copy() {
    let telemetry = Arc::new(Telemetry::new());
    let connection = register(&telemetry, "a");
    let other = register(&telemetry, "b");
    let (mut client_end, mut client) = io::duplex(32);
    let (mut remote_end, remote) = io::duplex(32);
    let forwarding = tokio::spawn(async move {
        let mut outbound = CountingStream::new(Box::new(remote), &connection);
        tokio::select! {
            _ = connection.cancellation().cancelled() => {},
            result = io::copy_bidirectional(&mut client, &mut outbound) => { result.unwrap(); },
        }
    });
    client_end.write_all(b"hello").await.unwrap();
    let mut upload = [0; 5];
    timeout(Duration::from_secs(2), remote_end.read_exact(&mut upload))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&upload, b"hello");

    assert!(telemetry.close_connection("a"));
    assert!(!telemetry.close_connection("a"));
    timeout(Duration::from_secs(2), forwarding)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        client_end.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(
        remote_end.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert!(!other.cancellation().is_cancelled());
    assert_eq!(telemetry.close_all(), 1);
    assert!(other.cancellation().is_cancelled());
    assert!(telemetry.connections_snapshot().is_empty());
}

#[tokio::test]
async fn samples_rates_and_resets_them_when_stopped() {
    let telemetry = Arc::new(Telemetry::new());
    let stop = CancellationToken::new();
    let sampler = {
        let telemetry = telemetry.clone();
        let stop = stop.clone();
        tokio::spawn(async move { telemetry.sample_rates(&stop).await })
    };
    let connection = register(&telemetry, "active");
    connection.record_upload(120);
    connection.record_download(60);
    timeout(Duration::from_secs(3), async {
        while telemetry.traffic_snapshot().upload_rate == 0
            || telemetry.traffic_snapshot().download_rate == 0
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let snapshot = telemetry.traffic_snapshot();
    assert!(snapshot.upload_rate > snapshot.download_rate);
    stop.cancel();
    sampler.await.unwrap();
    let snapshot = telemetry.traffic_snapshot();
    assert_eq!((snapshot.upload_rate, snapshot.download_rate), (0, 0));
    assert_eq!((snapshot.upload_total, snapshot.download_total), (120, 60));
}

#[tokio::test]
async fn idle_sampler_wakes_on_activity_and_returns_to_zero() {
    use std::{future::Future, task::Waker};

    let telemetry = Arc::new(Telemetry::new());
    let stop = CancellationToken::new();
    let sampler = telemetry.sample_rates(&stop);
    tokio::pin!(sampler);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(sampler.as_mut().poll(&mut cx).is_pending());

    let connection = register(&telemetry, "short-lived");
    // A stream can flush its last counters after its connection is removed.
    let (stream, _remote) = io::duplex(32);
    let mut stream = CountingStream::new(Box::new(stream), &connection);
    drop(connection);
    assert!(sampler.as_mut().poll(&mut cx).is_pending());
    stream.write_all(b"late upload").await.unwrap();
    drop(stream);

    let observe = async {
        timeout(Duration::from_secs(4), async {
            loop {
                if telemetry.traffic_snapshot().upload_rate > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            loop {
                if telemetry.traffic_snapshot().upload_rate == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(telemetry.connections_snapshot().is_empty());
        assert_eq!(telemetry.traffic_snapshot().upload_total, 11);
        stop.cancel();
    };
    tokio::join!(sampler, observe);
}
