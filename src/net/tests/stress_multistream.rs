//! Multi-stream server stability stress tests (HTTP/2 + HTTP/3 QUIC).
//!
//! Verifies that under high multiplexed stream concurrency, interleaved website
//! traffic, abrupt client resets/churn, and bidirectional mona/Rupin framed
//! payloads:
//! - every stream preserves 100% bit-for-bit integrity across initial padded,
//!   sparse-tail, and raw-tail framing transitions,
//! - no stream, connection, or receive-window permits leak after load drains,
//! - graceful shutdown completes cleanly without panics or deadlocks.

use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

struct EchoTarget {
    address: std::net::SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for EchoTarget {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_echo_target() -> EchoTarget {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = conns.join_next(), if !conns.is_empty() => {},
                accepted = listener.accept() => {
                    let Ok((mut socket, _)) = accepted else { break };
                    conns.spawn(async move {
                        let mut buf = [0u8; 16 * 1024];
                        loop {
                            match socket.read(&mut buf).await {
                                Ok(0) => {
                                    let _ = socket.shutdown().await;
                                    break;
                                }
                                Ok(n) => {
                                    if socket.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    });
                }
            }
        }
    });
    EchoTarget { address, task }
}

async fn stress_network(
    f: &Fixture,
    target: std::net::SocketAddr,
    max_connections: usize,
    max_streams: usize,
    max_tunnels_per_user: usize,
) -> Network {
    let mut cfg = Config::parse(include_str!("../../../config.example.toml")).unwrap();
    cfg.domain = f.config.domain.clone();
    cfg.acme.dns_zone = f.config.acme.dns_zone.clone();
    cfg.state_dir = f.config.state_dir.clone();
    cfg.credentials_file = f.config.credentials_file.clone();
    cfg.proxy.users = f.config.proxy.users.clone();
    cfg.website = f.config.website.clone();
    cfg.acme.certificate_ca_file = f.config.acme.certificate_ca_file.clone();
    cfg.listener.h1 = false;
    cfg.listener.tcp = f.config.listener.tcp;
    cfg.listener.udp = f.config.listener.udp;
    cfg.limits.max_connections = max_connections;
    cfg.limits.max_streams = max_streams;
    cfg.limits.max_pending_requests = max_streams.saturating_mul(2).clamp(128, 4096);
    cfg.limits.max_tunnels_per_user = max_tunnels_per_user;
    cfg.limits.max_total_receive_bytes = 256 * 1024 * 1024;
    cfg.limits.max_total_buffer_bytes = 256 * 1024 * 1024;
    cfg.limits.idle_timeout_secs = 10;
    cfg.limits.graceful_timeout_secs = 2;
    cfg.validate().unwrap();
    let cfg = Arc::new(cfg);

    let mut app = App::load(&cfg).unwrap();
    app.egress.test_target = Some(target);
    let stats = app.stats.clone();
    Network {
        redirect: None,
        app: Arc::new(app),
        tls: tls::Slot::load(&cfg).unwrap(),
        tcp: Some(TcpListener::bind("127.0.0.1:0").await.unwrap()),
        udp: Some(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
        additional: Vec::new(),
        connections: Budget::new(max_connections).unwrap(),
        config: cfg,
        stats,
    }
}

async fn h2_send_chunked(
    send: &mut ::h2::SendStream<Bytes>,
    mut data: Bytes,
    fin: bool,
) -> std::result::Result<(), ::h2::Error> {
    if data.is_empty() {
        return send.send_data(Bytes::new(), fin);
    }
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let cap = std::future::poll_fn(|cx| send.poll_capacity(cx))
            .await
            .expect("send stream closed unexpectedly")?;
        let take = cap.min(data.len());
        let chunk = data.split_to(take);
        let is_last = data.is_empty() && fin;
        send.send_data(chunk, is_last)?;
    }
    Ok(())
}

fn build_stream_payload(seed: u64, chunks: usize, chunk_size: usize) -> Vec<Vec<u8>> {
    (0..chunks)
        .map(|c| {
            let mut v = vec![0u8; chunk_size];
            let mut x = seed
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .wrapping_add(c as u64 + 1);
            for b in &mut v {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = x as u8;
            }
            v
        })
        .collect()
}

async fn wait_resources_drained(
    app: &Arc<App>,
    stats: &Arc<Stats>,
    budget_bytes: usize,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        let streams = stats.streams.load(Ordering::Relaxed);
        let tunnels = app.resources.tunnels.active();
        let requests = app.resources.requests.active();
        let conns = app.resources.connections.active();
        let waiting = app.resources.waiting.active();
        let rx_avail = app.resources.receive.available_permits();
        let buf_avail = app.resources.buffers.available.available_permits();
        if streams == 0
            && tunnels == 0
            && requests == 0
            && conns == 0
            && waiting == 0
            && rx_avail == budget_bytes
            && buf_avail == budget_bytes
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "server leaked resources after load drained: streams={streams} tunnels={tunnels} requests={requests} conns={conns} waiting={waiting} rx_leaked={} buf_leaked={}",
            budget_bytes.saturating_sub(rx_avail),
            budget_bytes.saturating_sub(buf_avail),
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn h2_client_custom(
    address: std::net::SocketAddr,
    ca: &std::path::Path,
    stream_window: u32,
    conn_window: u32,
) -> (H2Client, tokio::task::JoinHandle<()>) {
    let mut tls = SslConnector::builder(SslMethod::tls()).unwrap();
    tls.set_ca_file(ca).unwrap();
    tls.set_alpn_protos(b"\x02h2").unwrap();
    let io = tokio_boring::connect(
        tls.build().configure().unwrap(),
        "proxy.example.test",
        TcpStream::connect(address).await.unwrap(),
    )
    .await
    .unwrap();
    let exporter = super::exporter(io.ssl()).unwrap();
    let (sender, connection) = ::h2::client::Builder::new()
        .initial_window_size(stream_window)
        .initial_connection_window_size(conn_window)
        .handshake(io)
        .await
        .unwrap();
    let task = tokio::spawn(async move {
        let _ = connection.await;
    });
    (
        H2Client {
            sender,
            exporter,
            next_id: 1,
            last_proof: None,
        },
        task,
    )
}

struct H2Load {
    conns: usize,
    tunnels_per_conn: usize,
    site_reqs_per_conn: usize,
    chunks_per_stream: usize,
    chunk_size: usize,
    churn_resets: usize,
    window: Option<(u32, u32)>,
}

struct H3Load {
    conns: usize,
    tunnels_per_conn: usize,
    site_reqs_per_conn: usize,
    chunks_per_stream: usize,
    chunk_size: usize,
}

async fn run_h2_multistream_load(
    tcp_addr: std::net::SocketAddr,
    ca: PathBuf,
    load: H2Load,
) -> (usize, u64, Vec<u128>) {
    let total_bytes = Arc::new(AtomicU64::new(0));
    let mut conn_tasks = tokio::task::JoinSet::new();

    for c_idx in 0..load.conns {
        let ca = ca.clone();
        let total_bytes = total_bytes.clone();
        let tunnels_per_conn = load.tunnels_per_conn;
        let site_reqs_per_conn = load.site_reqs_per_conn;
        let chunks_per_stream = load.chunks_per_stream;
        let chunk_size = load.chunk_size;
        let churn_resets = load.churn_resets;
        let window = load.window;
        conn_tasks.spawn(async move {
            let (mut client, driver) = match window {
                Some((sw, cw)) => h2_client_custom(tcp_addr, &ca, sw, cw).await,
                None => h2_client(tcp_addr, &ca).await,
            };
            let mut stream_tasks = tokio::task::JoinSet::new();

            // 1. Open all multiplexed CONNECT tunnels on this single H2 connection.
            for s_idx in 0..tunnels_per_conn {
                client.sender = client.sender.ready().await.unwrap();
                let req = http::Request::builder()
                    .method("CONNECT")
                    .uri("example.org:443")
                    .header("proxy-authorization", auth())
                    .body(())
                    .unwrap();
                let (resp_fut, mut send) = client.send_request(req, false).unwrap();
                let seed = ((c_idx as u64) << 16) | (s_idx as u64);
                let total_bytes = total_bytes.clone();

                stream_tasks.spawn(async move {
                    let started = Instant::now();
                    let resp = tokio::time::timeout(Duration::from_secs(15), resp_fut)
                        .await
                        .expect("H2 CONNECT response timeout")
                        .unwrap();
                    assert_eq!(resp.status(), 200);
                    let mut recv = resp.into_body();

                    let chunks = build_stream_payload(seed, chunks_per_stream, chunk_size);
                    let expected: Vec<u8> = chunks.iter().flatten().copied().collect();

                    // Drive framed writes and reads concurrently to exercise full duplex backpressure.
                    let writer = tokio::spawn(async move {
                        let mut enc = mona_core::codec::Encoder::default();
                        for (i, plain) in chunks.iter().enumerate() {
                            let pad = enc.padding_limit(plain.len()).min(8);
                            let wire = Bytes::from(enc.encode(plain, pad).unwrap());
                            let fin = i + 1 == chunks.len();
                            h2_send_chunked(&mut send, wire, fin).await.unwrap();
                        }
                    });

                    let mut dec = mona_core::codec::Decoder::default();
                    let mut got = Vec::with_capacity(expected.len());
                    while let Some(part) =
                        tokio::time::timeout(Duration::from_secs(20), recv.data())
                            .await
                            .expect("H2 stream read timeout")
                    {
                        let part = part.unwrap();
                        let len = part.len();
                        let decoded = dec.feed(&part).unwrap();
                        got.extend_from_slice(&decoded);
                        let _ = recv.flow_control().release_capacity(len);
                    }
                    writer.await.unwrap();
                    dec.finish().unwrap();
                    assert_eq!(
                        got.len(),
                        expected.len(),
                        "stream byte length mismatch on conn={c_idx} stream={s_idx}"
                    );
                    assert_eq!(
                        got, expected,
                        "stream payload corruption on conn={c_idx} stream={s_idx}"
                    );
                    total_bytes.fetch_add((expected.len() * 2) as u64, Ordering::Relaxed);
                    started.elapsed().as_micros()
                });
            }

            // 2. Interleave website GET requests on the same multiplexed H2 connection.
            for _ in 0..site_reqs_per_conn {
                client.sender = client.sender.ready().await.unwrap();
                let req = http::Request::builder()
                    .method("GET")
                    .uri("https://proxy.example.test/")
                    .body(())
                    .unwrap();
                let (resp_fut, _) = client.send_request(req, true).unwrap();
                stream_tasks.spawn(async move {
                    let started = Instant::now();
                    let resp = tokio::time::timeout(Duration::from_secs(15), resp_fut)
                        .await
                        .expect("H2 site GET timeout")
                        .unwrap();
                    assert_eq!(resp.status(), 200);
                    let mut body = resp.into_body();
                    let mut out = Vec::new();
                    while let Some(chunk) = body.data().await {
                        let chunk = chunk.unwrap();
                        let n = chunk.len();
                        out.extend_from_slice(&chunk);
                        let _ = body.flow_control().release_capacity(n);
                    }
                    assert_eq!(out, b"<!doctype html><title>moon-naive test site</title>");
                    started.elapsed().as_micros()
                });
            }

            // 3. Inject abrupt client stream resets/drops (churn) on the same connection.
            for _ in 0..churn_resets {
                client.sender = client.sender.ready().await.unwrap();
                let req = http::Request::builder()
                    .method("CONNECT")
                    .uri("example.org:443")
                    .header("proxy-authorization", auth())
                    .body(())
                    .unwrap();
                let (resp_fut, mut send) = client.send_request(req, false).unwrap();
                send.send_reset(::h2::Reason::CANCEL);
                drop(resp_fut);
            }

            let mut latencies = Vec::with_capacity(tunnels_per_conn + site_reqs_per_conn);
            while let Some(res) = stream_tasks.join_next().await {
                latencies.push(res.unwrap());
            }
            drop(client);
            let _ = tokio::time::timeout(Duration::from_secs(5), driver).await;
            latencies
        });
    }

    let mut all_latencies = Vec::new();
    while let Some(res) = conn_tasks.join_next().await {
        all_latencies.extend(res.unwrap());
    }
    let completed = load.conns * (load.tunnels_per_conn + load.site_reqs_per_conn);
    (
        completed,
        total_bytes.load(Ordering::Relaxed),
        all_latencies,
    )
}

async fn run_h3_multistream_load(
    udp_addr: std::net::SocketAddr,
    ca: PathBuf,
    load: H3Load,
) -> (usize, u64) {
    let total_bytes = Arc::new(AtomicU64::new(0));
    let mut conn_tasks = tokio::task::JoinSet::new();

    for c_idx in 0..load.conns {
        let ca = ca.clone();
        let total_bytes = total_bytes.clone();
        let tunnels_per_conn = load.tunnels_per_conn;
        let site_reqs_per_conn = load.site_reqs_per_conn;
        let chunks_per_stream = load.chunks_per_stream;
        let chunk_size = load.chunk_size;
        conn_tasks.spawn(async move {
            let mut q = QClient::new(udp_addr, &ca).await;
            // Open all CONNECT tunnels + website GET streams concurrently on this QUIC conn.
            struct StreamCtx {
                id: u64,
                wire: Vec<u8>,
                sent: usize,
                expected: Vec<u8>,
                verified: bool,
            }
            let mut streams = Vec::with_capacity(tunnels_per_conn);
            for s_idx in 0..tunnels_per_conn {
                let id = q.request(
                    "CONNECT",
                    "example.org:443",
                    None,
                    Some(&auth()),
                    false,
                    false,
                );
                let seed = 0x5500_0000u64 | ((c_idx as u64) << 16) | (s_idx as u64);
                let chunks = build_stream_payload(seed, chunks_per_stream, chunk_size);
                let expected: Vec<u8> = chunks.iter().flatten().copied().collect();
                let mut enc = mona_core::codec::Encoder::default();
                let mut wire = Vec::new();
                for plain in &chunks {
                    let pad = enc.padding_limit(plain.len()).min(8);
                    wire.extend_from_slice(&enc.encode(plain, pad).unwrap());
                }
                streams.push(StreamCtx {
                    id,
                    wire,
                    sent: 0,
                    expected,
                    verified: false,
                });
            }
            let mut site_ids = Vec::with_capacity(site_reqs_per_conn);
            for _ in 0..site_reqs_per_conn {
                site_ids.push(q.request("GET", "proxy.example.test", Some("/"), None, false, true));
            }

            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                q.step().await;

                // Push available framed bytes on every open tunnel whose 200 response arrived.
                let mut all_done = true;
                for st in &mut streams {
                    let status = q.responses.get(&st.id).map(|r| r.status).unwrap_or(0);
                    if status == 200
                        && st.sent < st.wire.len()
                        && let Some(h3) = &mut q.h3
                    {
                        let rem = &st.wire[st.sent..];
                        let fin = true;
                        match h3.send_body(&mut q.conn, st.id, rem, fin) {
                            Ok(n) => {
                                st.sent += n;
                            }
                            Err(quiche::h3::Error::Done) => {}
                            Err(e) => panic!("H3 send_body error: {e:?}"),
                        }
                    }
                    if let Some(resp) = q.responses.get(&st.id) {
                        assert!(!resp.reset, "H3 tunnel stream {} was reset", st.id);
                        if resp.finished && st.sent == st.wire.len() {
                            if !st.verified {
                                assert_eq!(resp.status, 200);
                                let decoded = unframe(&resp.body);
                                assert_eq!(
                                    decoded, st.expected,
                                    "H3 payload mismatch conn={c_idx} stream={}",
                                    st.id
                                );
                                total_bytes
                                    .fetch_add((st.expected.len() * 2) as u64, Ordering::Relaxed);
                                st.verified = true;
                            }
                        } else {
                            all_done = false;
                        }
                    } else {
                        all_done = false;
                    }
                }
                for &sid in &site_ids {
                    if let Some(resp) = q.responses.get(&sid) {
                        if !resp.finished {
                            all_done = false;
                        } else {
                            assert_eq!(resp.status, 200);
                            assert_eq!(
                                resp.body,
                                b"<!doctype html><title>moon-naive test site</title>"
                            );
                        }
                    } else {
                        all_done = false;
                    }
                }
                if all_done {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "H3 multistream stress timed out on conn={c_idx}"
                );
            }
            let _ = q.conn.close(true, 0x100, b"done");
            q.step().await;
        });
    }

    while let Some(res) = conn_tasks.join_next().await {
        res.unwrap();
    }
    (
        load.conns * (load.tunnels_per_conn + load.site_reqs_per_conn),
        total_bytes.load(Ordering::Relaxed),
    )
}

#[tokio::test]
async fn multistream_h2_and_h3_concurrent_stability() {
    let f = fixture();
    let echo = spawn_echo_target().await;
    let net = stress_network(&f, echo.address, 32, 128, 128).await;
    let tcp_addr = net.tcp_addr().unwrap();
    let udp_addr = net.udp_addr().unwrap();
    let app = net.app.clone();
    let stats = net.stats.clone();
    let (stop, stop_rx) = watch::channel(false);
    let server = tokio::spawn(async move { net.run(stop_rx).await });

    // Run H2 (4 conns x 12 tunnels + 4 site + 2 resets) and H3 (2 conns x 6 tunnels + 2 site) concurrently!
    let (h2_res, h3_res) = tokio::join!(
        run_h2_multistream_load(
            tcp_addr,
            f.ca.clone(),
            H2Load {
                conns: 4,
                tunnels_per_conn: 12,
                site_reqs_per_conn: 4,
                chunks_per_stream: 10,
                chunk_size: 4096,
                churn_resets: 2,
                window: None,
            },
        ),
        run_h3_multistream_load(
            udp_addr,
            f.ca.clone(),
            H3Load {
                conns: 2,
                tunnels_per_conn: 6,
                site_reqs_per_conn: 2,
                chunks_per_stream: 6,
                chunk_size: 2048,
            },
        ),
    );

    assert_eq!(h2_res.0, 4 * (12 + 4));
    assert_eq!(h3_res.0, 2 * (6 + 2));
    assert!(h2_res.1 > 0 && h3_res.1 > 0);
    assert_eq!(stats.h2_connections.load(Ordering::Relaxed), 4);
    assert_eq!(stats.h3_connections.load(Ordering::Relaxed), 2);

    wait_resources_drained(&app, &stats, 256 * 1024 * 1024, Duration::from_secs(10)).await;
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("server graceful shutdown timed out")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn multistream_overload_backpressure_and_recovery() {
    let f = fixture();
    let echo = spawn_echo_target().await;
    // Deliberately cap max_streams = 16 while blasting 48 concurrent tunnels across 4 H2 conns.
    let net = stress_network(&f, echo.address, 16, 16, 16).await;
    let tcp_addr = net.tcp_addr().unwrap();
    let app = net.app.clone();
    let stats = net.stats.clone();
    let (stop, stop_rx) = watch::channel(false);
    let server = tokio::spawn(async move { net.run(stop_rx).await });

    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let ca = f.ca.clone();
        tasks.spawn(async move {
            let (mut client, driver) = h2_client(tcp_addr, &ca).await;
            let mut ok = 0usize;
            let mut shed = 0usize;
            let mut futs = Vec::new();
            for _ in 0..12 {
                client.sender = client.sender.ready().await.unwrap();
                let req = http::Request::builder()
                    .method("CONNECT")
                    .uri("example.org:443")
                    .header("proxy-authorization", auth())
                    .body(())
                    .unwrap();
                futs.push(client.send_request(req, false).unwrap());
            }
            for (resp_fut, mut send) in futs {
                match tokio::time::timeout(Duration::from_secs(5), resp_fut)
                    .await
                    .expect("overload response timeout")
                {
                    Ok(resp) if resp.status() == 200 => {
                        ok += 1;
                        let _ = send.send_data(Bytes::new(), true);
                    }
                    Ok(resp) if resp.status() == 503 => {
                        shed += 1;
                    }
                    Err(e) if e.reason() == Some(::h2::Reason::REFUSED_STREAM) => {
                        shed += 1;
                    }
                    other => panic!("unexpected overload outcome: {other:?}"),
                }
            }
            drop(client);
            let _ = tokio::time::timeout(Duration::from_secs(5), driver).await;
            (ok, shed)
        });
    }
    let (mut total_ok, mut total_shed) = (0usize, 0usize);
    while let Some(res) = tasks.join_next().await {
        let (ok, shed) = res.unwrap();
        total_ok += ok;
        total_shed += shed;
    }
    assert!(total_ok > 0, "expected some admitted streams during burst");
    assert!(
        total_shed > 0,
        "expected backpressure shedding during burst"
    );
    wait_resources_drained(&app, &stats, 256 * 1024 * 1024, Duration::from_secs(10)).await;

    // Immediate recovery: server must handle full healthy traffic right after overload.
    let (recovered, bytes, _) = run_h2_multistream_load(
        tcp_addr,
        f.ca.clone(),
        H2Load {
            conns: 2,
            tunnels_per_conn: 6,
            site_reqs_per_conn: 2,
            chunks_per_stream: 4,
            chunk_size: 2048,
            churn_resets: 0,
            window: None,
        },
    )
    .await;
    assert_eq!(recovered, 2 * (6 + 2));
    assert!(bytes > 0);
    wait_resources_drained(&app, &stats, 256 * 1024 * 1024, Duration::from_secs(10)).await;

    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("server graceful shutdown timed out after overload recovery")
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "heavy multi-stream endurance stress test: run with `ulimit -n 4096 && cargo test --release --locked -p mona --lib stress_multistream_h2_h3_sustained_load -- --ignored --nocapture`"]
async fn stress_multistream_h2_h3_sustained_load() {
    let f = fixture();
    let echo = spawn_echo_target().await;
    let net = stress_network(&f, echo.address, 64, 1024, 1024).await;
    let tcp_addr = net.tcp_addr().unwrap();
    let udp_addr = net.udp_addr().unwrap();
    let app = net.app.clone();
    let stats = net.stats.clone();
    let (stop, stop_rx) = watch::channel(false);
    let server = tokio::spawn(async move { net.run(stop_rx).await });

    const WAVES: usize = 3;
    let mut grand_bytes = 0u64;
    let mut grand_h2_streams = 0usize;
    let mut grand_h3_streams = 0usize;
    let total_started = Instant::now();

    for wave in 1..=WAVES {
        let started = Instant::now();
        // Per wave:
        // - 16 H2 conns x 32 multiplexed tunnels (512 concurrent H2 tunnels, 128 KiB duplex each)
        //   + 64 interleaved website GETs + 32 abrupt CANCEL resets (256 KiB / 1 MiB H2 windows)
        // - 8 H3 QUIC conns x 8 multiplexed tunnels (64 concurrent H3 tunnels) + 16 H3 website GETs
        let (h2_res, h3_res) = tokio::join!(
            run_h2_multistream_load(
                tcp_addr,
                f.ca.clone(),
                H2Load {
                    conns: 16,
                    tunnels_per_conn: 32,
                    site_reqs_per_conn: 4,
                    chunks_per_stream: 16,
                    chunk_size: 8192,
                    churn_resets: 2,
                    window: Some((256 * 1024, 1024 * 1024)),
                },
            ),
            run_h3_multistream_load(
                udp_addr,
                f.ca.clone(),
                H3Load {
                    conns: 8,
                    tunnels_per_conn: 8,
                    site_reqs_per_conn: 2,
                    chunks_per_stream: 12,
                    chunk_size: 4096,
                },
            ),
        );
        let elapsed = started.elapsed();

        let mut lats = h2_res.2;
        lats.sort_unstable();
        let p50_ms = lats[lats.len() / 2] as f64 / 1000.0;
        let p99_ms = lats[(lats.len() * 99) / 100] as f64 / 1000.0;
        let wave_mib = (h2_res.1 + h3_res.1) as f64 / (1024.0 * 1024.0);
        let mib_per_sec = wave_mib / elapsed.as_secs_f64();

        grand_bytes += h2_res.1 + h3_res.1;
        grand_h2_streams += h2_res.0;
        grand_h3_streams += h3_res.0;

        assert_eq!(stats.h2_connections.load(Ordering::Relaxed), 16 * wave);
        assert_eq!(stats.h3_connections.load(Ordering::Relaxed), 8 * wave);
        wait_resources_drained(&app, &stats, 256 * 1024 * 1024, Duration::from_secs(15)).await;
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let rss = status
            .lines()
            .find(|l| l.starts_with("VmRSS:"))
            .unwrap_or("VmRSS: n/a");

        println!(
            "WAVE {wave}/{WAVES} OK | h2_streams={} h3_streams={} resets=32 | payload={wave_mib:.1} MiB in {:.2}s ({mib_per_sec:.1} MiB/s) | h2_p50={p50_ms:.1} ms h2_p99={p99_ms:.1} ms | {rss} | leaked=(streams={}, tunnels={}, requests={}, conns={}, rx={}, buf={})",
            h2_res.0,
            h3_res.0,
            elapsed.as_secs_f64(),
            stats.streams.load(Ordering::Relaxed),
            app.resources.tunnels.active(),
            app.resources.requests.active(),
            app.resources.connections.active(),
            (256 * 1024 * 1024usize).saturating_sub(app.resources.receive.available_permits()),
            (256 * 1024 * 1024usize)
                .saturating_sub(app.resources.buffers.available.available_permits()),
        );
    }

    let grand_elapsed = total_started.elapsed();
    let grand_mib = grand_bytes as f64 / (1024.0 * 1024.0);
    println!(
        "ENDURANCE SUMMARY | waves={WAVES} total_h2_streams={grand_h2_streams} total_h3_streams={grand_h3_streams} total_resets={} | total_payload={grand_mib:.1} MiB in {:.2}s ({:.1} MiB/s avg)",
        32 * WAVES,
        grand_elapsed.as_secs_f64(),
        grand_mib / grand_elapsed.as_secs_f64(),
    );

    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("server graceful shutdown timed out under stress")
        .unwrap()
        .unwrap();
}
