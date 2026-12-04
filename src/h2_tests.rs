use super::reload_tests::{data_kubeconfig, file_kubeconfig, tmp_dir, world, World};
use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::Mutex;
use std::time::Duration;
use tokio_rustls::TlsAcceptor;

const EVENT: &str =
    "{\"type\":\"ADDED\",\"object\":{\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"a\"}}}\n";
const META_EVENT: &str = "{\"type\":\"ADDED\",\"object\":{\"apiVersion\":\"meta.k8s.io/v1\",\"kind\":\"PartialObjectMetadata\",\"metadata\":{\"name\":\"a\"}}}\n";
const META_LIST: &str = "{\"apiVersion\":\"meta.k8s.io/v1\",\"kind\":\"PartialObjectMetadataList\",\"metadata\":{\"resourceVersion\":\"7\"},\"items\":[{\"apiVersion\":\"v1\",\"kind\":\"PartialObjectMetadata\",\"metadata\":{\"name\":\"a\"}}]}";

/// An in-process HTTP/2 apiserver: a path containing `watch=true` gets one
/// event and is held open; anything else answers `ok`, or a
/// `PartialObjectMetadataList` when asked for one.
struct Server {
    port: u16,
    accepts: Arc<AtomicUsize>,
    /// (path, Accept) of every request.
    seen: Arc<Mutex<Vec<(String, String)>>>,
    /// Bump to abruptly close every open connection with a GOAWAY.
    kill: tokio::sync::watch::Sender<u64>,
    /// The next connection completes the TLS and h2 handshake and is then
    /// never read again, as a peer that vanished without closing the socket.
    stall_next: Arc<AtomicBool>,
    /// Bump to blackhole every connection open now: the socket stays open but
    /// is never read again, so requests and PINGs on it go unanswered. Later
    /// connections are served.
    freeze: tokio::sync::watch::Sender<u64>,
    /// Connections the client closed (the server saw end of connection).
    closed: Arc<AtomicUsize>,
    /// The next connection speaks raw frames: it answers the first request
    /// and sends GOAWAY(last-stream-id = 1, NO_ERROR) on the second, which
    /// h2's own server cannot be made to do deterministically.
    goaway_below_next: Arc<AtomicBool>,
    /// Requests the raw GOAWAY connection received at or above stream 3.
    goaway_below_hits: Arc<AtomicUsize>,
    /// The raw connection answers the second request with a protocol
    /// violation instead of GOAWAY, so the client fails the connection itself.
    protocol_error: Arc<AtomicBool>,
    /// The next N requests are reset with REFUSED_STREAM.
    refuse: Arc<AtomicUsize>,
    /// `/slow` answers once this is notified.
    release: Arc<tokio::sync::Notify>,
    /// Bump to send graceful GOAWAY and keep serving open streams.
    drain: tokio::sync::watch::Sender<u64>,
    acceptor: Arc<Mutex<TlsAcceptor>>,
}

struct Shared {
    seen: Arc<Mutex<Vec<(String, String)>>>,
    kill: tokio::sync::watch::Sender<u64>,
    refuse: Arc<AtomicUsize>,
    release: Arc<tokio::sync::Notify>,
}

impl Server {
    async fn start(w: &World, max_streams: u32) -> Self {
        Self::start_with(w, Some(max_streams)).await
    }

    /// `None` omits MAX_CONCURRENT_STREAMS from SETTINGS.
    async fn start_with(w: &World, max_streams: Option<u32>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let s = Self {
            port,
            accepts: Arc::default(),
            seen: Arc::default(),
            kill: tokio::sync::watch::channel(0).0,
            stall_next: Arc::default(),
            freeze: tokio::sync::watch::channel(0).0,
            closed: Arc::default(),
            goaway_below_next: Arc::default(),
            goaway_below_hits: Arc::default(),
            protocol_error: Arc::default(),
            refuse: Arc::default(),
            release: Arc::default(),
            drain: tokio::sync::watch::channel(0).0,
            acceptor: Arc::new(Mutex::new(w.acceptor_alpn(&[b"h2"]))),
        };
        let shared = Arc::new(Shared {
            seen: s.seen.clone(),
            kill: s.kill.clone(),
            refuse: s.refuse.clone(),
            release: s.release.clone(),
        });
        let protocol_error = s.protocol_error.clone();
        let freeze = s.freeze.clone();
        let closed = s.closed.clone();
        let (accepts, kill, drain, stall, goaway_below, hits, acceptor) = (
            s.accepts.clone(),
            s.kill.clone(),
            s.drain.clone(),
            s.stall_next.clone(),
            s.goaway_below_next.clone(),
            s.goaway_below_hits.clone(),
            s.acceptor.clone(),
        );
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                accepts.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.lock().unwrap().clone();
                let (shared, mut kill, mut drain) =
                    (shared.clone(), kill.subscribe(), drain.subscribe());
                let mut freeze = freeze.subscribe();
                let closed = closed.clone();
                let stall = stall.swap(false, Ordering::SeqCst);
                let raw = goaway_below.swap(false, Ordering::SeqCst);
                let hits = hits.clone();
                let violate = protocol_error.load(Ordering::SeqCst);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    if raw {
                        return raw_goaway_below(tls, hits, violate).await;
                    }
                    let mut builder = h2::server::Builder::new();
                    if let Some(n) = max_streams {
                        builder.max_concurrent_streams(n);
                    }
                    let mut conn = builder.handshake::<_, bytes::Bytes>(tls).await.unwrap();
                    if stall {
                        return std::future::pending().await;
                    }
                    loop {
                        tokio::select! {
                            next = conn.accept() => {
                                let Some(Ok((req, respond))) = next else {
                                    closed.fetch_add(1, Ordering::SeqCst);
                                    return;
                                };
                                tokio::spawn(handle(req, respond, shared.clone()));
                            }
                            _ = freeze.changed() => return std::future::pending().await,
                            _ = kill.changed() => {
                                conn.abrupt_shutdown(h2::Reason::INTERNAL_ERROR);
                                std::future::poll_fn(|cx| conn.poll_closed(cx)).await.ok();
                                return;
                            }
                            _ = drain.changed() => conn.graceful_shutdown(),
                        }
                    }
                });
            }
        });
        s
    }

    fn accepts(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }

    fn accept_for(&self, needle: &str) -> Vec<String> {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .filter(|(p, _)| p.contains(needle))
            .map(|(_, a)| a.clone())
            .collect()
    }
}

async fn handle(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    shared: Arc<Shared>,
) {
    if shared
        .refuse
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
    {
        respond.send_reset(h2::Reason::REFUSED_STREAM);
        return;
    }
    let accept = req
        .headers()
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let path = req.uri().path_and_query().unwrap().to_string();
    shared
        .seen
        .lock()
        .unwrap()
        .push((format!("{} {path}", req.method()), accept.clone()));
    let ok = hyper::Response::builder().status(200).body(()).unwrap();
    if path.contains("/die") {
        shared.kill.send_modify(|g| *g += 1);
        std::future::pending::<()>().await;
    } else if path.contains("/hang") {
        std::future::pending::<()>().await;
    } else if path.contains("/slow") {
        shared.release.notified().await;
        let mut send = respond.send_response(ok, false).unwrap();
        send.send_data(bytes::Bytes::from("ok"), true).unwrap();
    } else if path.contains("/big") {
        let mut send = respond.send_response(ok, false).unwrap();
        send.send_data(bytes::Bytes::from(vec![b'x'; 8 << 20]), true)
            .unwrap();
    } else if path.contains("watch=true") {
        let mut send = respond.send_response(ok, false).unwrap();
        let ev = if accept.contains("as=PartialObjectMetadata;") {
            META_EVENT
        } else {
            EVENT
        };
        send.send_data(bytes::Bytes::from(ev), false).unwrap();
        std::future::pending::<()>().await;
    } else {
        let body = if accept.contains("as=PartialObjectMetadataList;") {
            META_LIST
        } else {
            "ok"
        };
        let mut send = respond.send_response(ok, false).unwrap();
        send.send_data(bytes::Bytes::from(body), true).unwrap();
    }
}

async fn raw_goaway_below<S>(mut io: S, hits: Arc<AtomicUsize>, violate: bool)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut f = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        f.extend([kind, flags]);
        f.extend(stream.to_be_bytes());
        f.extend(payload);
        f
    }
    let mut preface = [0u8; 24];
    io.read_exact(&mut preface).await.unwrap();
    io.write_all(&frame(4, 0, 0, &[])).await.unwrap();
    loop {
        let mut head = [0u8; 9];
        if io.read_exact(&mut head).await.is_err() {
            return;
        }
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let (kind, flags) = (head[3], head[4]);
        let stream = u32::from_be_bytes([head[5] & 0x7f, head[6], head[7], head[8]]);
        let mut payload = vec![0u8; len];
        io.read_exact(&mut payload).await.unwrap();
        let reply = match (kind, flags & 1) {
            (4, 0) => frame(4, 1, 0, &[]),
            (6, 0) => frame(6, 1, 0, &payload),
            (1, _) if stream == 1 => {
                let mut r = frame(1, 4, 1, &[0x88]);
                r.extend(frame(0, 1, 1, b"ok"));
                r
            }
            (1, _) => {
                hits.fetch_add(1, Ordering::SeqCst);
                if violate {
                    frame(0, 0, 0, b"x")
                } else {
                    frame(7, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0])
                }
            }
            _ => continue,
        };
        io.write_all(&reply).await.unwrap();
    }
}

fn client_for(w: &World, port: u16, tag: &str) -> Arc<HyperApiClient> {
    let dir = tmp_dir(tag);
    Arc::new(kubeconfig_client(&data_kubeconfig(&dir, port, w)).unwrap())
}

fn spawn_watches(
    client: &Arc<HyperApiClient>,
    n: usize,
    events: &Arc<AtomicUsize>,
) -> Vec<tokio::task::JoinHandle<anyhow::Result<()>>> {
    (0..n)
        .map(|_| {
            let (c, ev) = (client.clone(), events.clone());
            tokio::spawn(async move {
                c.watch_stream("/api/v1/configmaps?watch=true", move |_| {
                    ev.fetch_add(1, Ordering::SeqCst);
                })
                .await
            })
        })
        .collect()
}

async fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !cond() {
        assert!(std::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn get_ok(c: &HyperApiClient) {
    let (status, body) = c.request(Method::GET, "/healthz", None).await.unwrap();
    assert!(status.is_success() && body == "ok", "{status} {body}");
}

/// Each watch used to own a TCP + TLS connection with its buffers (32 kB per
/// idle watch in a 8 MiB-budget controller manager). All of them, and the
/// plain requests between, must ride one connection.
#[tokio::test]
async fn watches_and_requests_share_one_connection() {
    let w = world("h2-share");
    let server = Server::start(&w, 200).await;
    let client = client_for(&w, server.port, "h2-share");
    let events = Arc::new(AtomicUsize::new(0));
    let watches = spawn_watches(&client, 20, &events);
    wait_for("20 watch events", || events.load(Ordering::SeqCst) == 20).await;
    get_ok(&client).await;
    assert_eq!(
        server.accepts(),
        1,
        "20 watches and a request must be streams of one connection"
    );
    assert!(watches.iter().all(|h| !h.is_finished()));
}

/// A watch queued behind `MAX_CONCURRENT_STREAMS` watches would never start,
/// since the ones ahead of it never end. The server's limit comes from its
/// SETTINGS, here 3; 7 watches need 3 connections.
#[tokio::test]
async fn streams_past_the_server_limit_open_another_connection() {
    let w = world("h2-cap");
    let server = Server::start(&w, 3).await;
    let client = client_for(&w, server.port, "h2-cap");
    let events = Arc::new(AtomicUsize::new(0));
    let watches = spawn_watches(&client, 7, &events);
    wait_for("7 watch events", || events.load(Ordering::SeqCst) == 7).await;
    assert_eq!(server.accepts(), 3, "7 streams at 3 per connection");
    assert!(
        watches.iter().all(|h| !h.is_finished()),
        "no watch may fail at the limit"
    );
    get_ok(&client).await;
}

/// The apiserver restarting (or sending GOAWAY) takes every watch down at
/// once. Each must end in an error, not hang or end quietly, so the informers
/// back off and resume; the next stream must dial a new connection rather than
/// reuse the dead one.
#[tokio::test]
async fn goaway_errors_every_watch_and_the_next_stream_reconnects() {
    let w = world("h2-goaway");
    let server = Server::start(&w, 200).await;
    let client = client_for(&w, server.port, "h2-goaway");
    let events = Arc::new(AtomicUsize::new(0));
    let watches = spawn_watches(&client, 5, &events);
    wait_for("5 watch events", || events.load(Ordering::SeqCst) == 5).await;

    server.kill.send_modify(|g| *g += 1);
    for (i, h) in watches.into_iter().enumerate() {
        let r = tokio::time::timeout(Duration::from_secs(5), h)
            .await
            .unwrap_or_else(|_| panic!("watch {i} hung after GOAWAY"))
            .unwrap();
        assert!(r.is_err(), "watch {i} must error after GOAWAY, got {r:?}");
    }

    get_ok(&client).await;
    let again = spawn_watches(&client, 5, &events);
    wait_for("5 reconnected watch events", || {
        events.load(Ordering::SeqCst) == 10
    })
    .await;
    assert_eq!(server.accepts(), 2, "one new connection for all of them");
    assert!(again.iter().all(|h| !h.is_finished()));
}

/// A peer that vanishes without closing the socket leaves a shared connection
/// that looks open. Left alone, every reconnect would pick it again. An
/// unanswered PING must close it.
#[tokio::test]
async fn unresponsive_connection_is_closed_by_keepalive_and_replaced() {
    let w = world("h2-stall");
    let server = Server::start(&w, 200).await;
    server.stall_next.store(true, Ordering::SeqCst);
    let mut client = HyperApiClient::new(
        format!("https://127.0.0.1:{}", server.port),
        kubeconfig_client(&data_kubeconfig(&tmp_dir("h2-stall"), server.port, &w))
            .unwrap()
            .connector,
        None,
    );
    client.h2_keepalive = (Duration::from_millis(50), Duration::from_millis(100));

    let started = std::time::Instant::now();
    let r = client.request(Method::GET, "/healthz", None).await;
    assert!(r.is_err(), "request to a stalled peer must fail: {r:?}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "keepalive must end it well before the 30s request timeout"
    );
    get_ok(&client).await;
    assert_eq!(
        server.accepts(),
        2,
        "the dead connection must not be reused"
    );
}

/// A request that times out on a blackholed connection must not leave it in
/// the pool: the retry would queue on it until keepalive (30s interval, 10s
/// timeout by default) notices. Keepalive stays at its long default here, so
/// only the timeout can have evicted the connection.
#[tokio::test]
async fn timed_out_request_evicts_its_connection_and_the_retry_dials_fresh() {
    let w = world("h2-evict");
    let server = Server::start(&w, 200).await;
    let client = client_for(&w, server.port, "h2-evict");
    get_ok(&client).await;
    assert_eq!(server.accepts(), 1);
    server.freeze.send_modify(|v| *v += 1);

    let timeout = Duration::from_millis(300);
    let call = |c: Arc<HyperApiClient>| async move {
        c.request_with_content_type_timeout(
            Method::GET,
            "/healthz",
            None,
            "application/json",
            ACCEPT_JSON,
            timeout,
        )
        .await
    };
    let r = call(client.clone()).await;
    assert!(r.is_err(), "request on a blackholed connection: {r:?}");

    let started = std::time::Instant::now();
    let (status, body) = call(client.clone()).await.expect("the retry dials fresh");
    assert!(status.is_success() && body == "ok", "{status} {body}");
    assert!(
        started.elapsed() < timeout + Duration::from_secs(1),
        "the retry took {:?}",
        started.elapsed()
    );
    assert_eq!(server.accepts(), 2, "the retry must use a new connection");
}

/// The caller-chosen timeout evicts exactly as the default one does, which a
/// caller's own `tokio::time::timeout` around the call cannot.
#[tokio::test]
async fn caller_timeout_evicts_and_the_retry_dials_fresh() {
    let w = world("h2-evict-pub");
    let server = Server::start(&w, 200).await;
    let client = client_for(&w, server.port, "h2-evict-pub");
    get_ok(&client).await;
    server.freeze.send_modify(|v| *v += 1);

    let t = Duration::from_millis(300);
    let started = std::time::Instant::now();
    let r = client
        .request_with_timeout(Method::GET, "/healthz", None, t)
        .await;
    assert!(r.is_err(), "{r:?}");
    assert!(started.elapsed() < t + Duration::from_secs(1));

    let started = std::time::Instant::now();
    let (status, body) = client
        .request_with_timeout(Method::GET, "/healthz", None, t)
        .await
        .expect("the retry dials fresh");
    assert!(status.is_success() && body == "ok", "{status} {body}");
    assert!(started.elapsed() < t + Duration::from_secs(1));
    assert_eq!(server.accepts(), 2);
}

/// A watch whose setup times out evicts its connection too.
#[tokio::test]
async fn watch_setup_timeout_evicts_its_connection() {
    let w = world("h2-evict-watch");
    let server = Server::start(&w, 200).await;
    let client = client_for(&w, server.port, "h2-evict-watch");
    get_ok(&client).await;
    server.freeze.send_modify(|v| *v += 1);

    let r = client
        .watch_stream_setup_timeout(
            "/api/v1/configmaps?watch=true",
            ACCEPT_JSON,
            Duration::from_millis(300),
            |_| {},
        )
        .await;
    assert!(r.is_err(), "{r:?}");
    let t = Duration::from_millis(300);
    client
        .request_with_timeout(Method::GET, "/healthz", None, t)
        .await
        .expect("the next request dials fresh");
    assert_eq!(server.accepts(), 2);
}

/// Eviction leaves streams already open on the connection running, and the
/// connection closes once the last of them ends.
#[tokio::test]
async fn evicted_connection_keeps_open_streams_and_closes_after_them() {
    let w = world("h2-evict-close");
    let server = Server::start(&w, 200).await;
    let client = client_for(&w, server.port, "h2-evict-close");
    let events = Arc::new(AtomicUsize::new(0));
    let watch = spawn_watches(&client, 1, &events).pop().unwrap();
    wait_for("watch event", || events.load(Ordering::SeqCst) == 1).await;

    let r = client
        .request_with_timeout(Method::GET, "/slow", None, Duration::from_millis(300))
        .await;
    assert!(r.is_err(), "{r:?}");
    get_ok(&client).await;
    assert_eq!(server.accepts(), 2, "the evicted connection is not reused");
    assert!(!watch.is_finished(), "the open watch must keep running");
    assert_eq!(server.closed.load(Ordering::SeqCst), 0);

    watch.abort();
    wait_for("evicted connection closed", || {
        server.closed.load(Ordering::SeqCst) == 1
    })
    .await;
}

/// The h2 connection outlives a CA / client-cert rotation unless told
/// otherwise: the open watch must end (so its reconnect uses the new
/// material) and new streams must dial a new connection that trusts the new CA.
#[tokio::test]
async fn rotation_moves_streams_to_a_new_connection_with_new_trust() {
    let (a, b) = (world("a"), world("b"));
    let dir = tmp_dir("h2-rotate");
    a.write_files(&dir);
    let server = Server::start(&a, 200).await;
    let fast = Duration::from_millis(50);
    let client = Arc::new(
        kubeconfig_client_with_reload(&file_kubeconfig(&dir, server.port), Some(fast)).unwrap(),
    );
    get_ok(&client).await;
    let events = Arc::new(AtomicUsize::new(0));
    let watch = spawn_watches(&client, 1, &events).pop().unwrap();
    wait_for("watch event", || events.load(Ordering::SeqCst) == 1).await;

    *server.acceptor.lock().unwrap() = b.acceptor_alpn(&[b"h2"]);
    b.write_files(&dir);

    let r = tokio::time::timeout(Duration::from_secs(5), watch)
        .await
        .expect("open watch must end after rotation")
        .unwrap();
    assert!(r.is_ok(), "rotation ends a watch cleanly: {r:?}");
    assert_eq!(server.accepts(), 1);
    get_ok(&client).await;
    assert_eq!(
        server.accepts(),
        2,
        "the next stream must dial a new connection with the new trust"
    );
}

/// Only an h2 negotiation may take the shared path; a server that selects
/// http/1.1 must still work, with a connection per watch.
#[tokio::test]
async fn http1_server_is_served_over_http1() {
    let w = world("h2-fallback");
    let (port, counts) = super::reuse_tests::serve_with(
        Arc::new(Mutex::new(w.acceptor_alpn(&[b"http/1.1"]))),
        super::reuse_tests::Mode::KeepAlive,
    )
    .await;
    let client = client_for(&w, port, "h2-fallback");
    for _ in 0..3 {
        get_ok(&client).await;
    }
    assert_eq!(
        counts.requests.load(Ordering::SeqCst),
        3,
        "requests must reach the HTTP/1.1 server"
    );
    assert_eq!(
        counts.accepts.load(Ordering::SeqCst),
        1,
        "HTTP/1.1 keep-alive pooling must still apply"
    );
}

/// A metadata informer lists with `PartialObjectMetadataList` and watches with
/// `PartialObjectMetadata`; if the Accept does not reach the server it sends
/// full objects (twice the bytes in every one of ~67 caches).
#[tokio::test]
async fn metadata_accept_reaches_the_server_for_list_and_watch() {
    let w = world("h2-accept");
    let server = Server::start(&w, 200).await;
    let client = client_for(&w, server.port, "h2-accept");

    let (status, body) = client
        .request_accept(Method::GET, "/api/v1/pods", ACCEPT_METADATA_LIST)
        .await
        .unwrap();
    assert!(status.is_success());
    let list: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(list["kind"], "PartialObjectMetadataList");
    assert_eq!(list["items"][0]["kind"], "PartialObjectMetadata");
    assert_eq!(
        server.accept_for("/api/v1/pods"),
        vec![ACCEPT_METADATA_LIST.to_owned()]
    );

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let c = client.clone();
    let watch = tokio::spawn(async move {
        c.watch_stream_accept("/api/v1/pods?watch=true", ACCEPT_METADATA, move |ev| {
            let _ = tx.send(ev);
        })
        .await
    });
    let ev = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev["object"]["kind"], "PartialObjectMetadata");
    assert_eq!(
        server.accept_for("watch=true"),
        vec![ACCEPT_METADATA.to_owned()]
    );
    watch.abort();

    client.request(Method::GET, "/healthz", None).await.unwrap();
    assert_eq!(
        server.accept_for("/healthz"),
        vec![ACCEPT_JSON.to_owned()],
        "plain requests keep asking for plain JSON"
    );
}

fn posts(server: &Server) -> usize {
    server
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(p, _)| p.starts_with("POST"))
        .count()
}

async fn post(c: &HyperApiClient, path: &str) -> anyhow::Result<(hyper::StatusCode, String)> {
    c.request(Method::POST, path, Some("{}".to_owned())).await
}

/// A leaked slot shrinks a connection's capacity for good: at the server's
/// limit of 2, a request that timed out, one that was dropped, and a watch
/// that was aborted must all give their slot back, or later requests would
/// keep dialling new connections.
#[tokio::test]
async fn cancelled_requests_and_watches_release_their_stream_slot() {
    let w = world("h2-slot");
    let server = Server::start(&w, 2).await;
    let client = client_for(&w, server.port, "h2-slot");
    get_ok(&client).await;

    let c = client.clone();
    let dropped = tokio::spawn(async move { c.request(Method::GET, "/hang", None).await });
    wait_for("hang reached server", || {
        server.accept_for("/hang").len() == 1
    })
    .await;
    let timed_out = tokio::time::timeout(
        Duration::from_millis(100),
        client.request(Method::GET, "/hang", None),
    )
    .await;
    assert!(timed_out.is_err(), "the hung request must time out");
    assert_eq!(
        client.h2.active(),
        1,
        "only the unfinished request holds a slot"
    );
    dropped.abort();

    let events = Arc::new(AtomicUsize::new(0));
    let watch = spawn_watches(&client, 1, &events).pop().unwrap();
    wait_for("watch event", || events.load(Ordering::SeqCst) == 1).await;
    watch.abort();

    wait_for("slots released", || client.h2.active() == 0).await;
    for _ in 0..3 {
        get_ok(&client).await;
    }
    assert_eq!(
        server.accepts(),
        1,
        "N+1 requests at a cap of N must reuse the connection once slots are free"
    );
}

/// Replaying a POST the server already processed creates the object twice
/// (or fails with a spurious AlreadyExists). A connection killed with GOAWAY
/// after the server accepted the POST must surface the error, not resend.
#[tokio::test]
async fn written_post_is_not_retried_when_goaway_covers_its_stream() {
    let w = world("h2-nopost");
    let server = Server::start(&w, 200).await;
    let client = client_for(&w, server.port, "h2-nopost");
    get_ok(&client).await;

    let r = tokio::time::timeout(Duration::from_secs(5), post(&client, "/die"))
        .await
        .expect("must not hang");
    assert!(r.is_err(), "the POST must fail, got {r:?}");
    assert_eq!(
        posts(&server),
        1,
        "the POST must reach the server exactly once"
    );
    assert_eq!(server.accepts(), 1, "no retry means no new connection");
}

/// A GOAWAY the client raises itself (the peer broke the protocol after the
/// POST was written) is not the peer's proof it ignored the stream: resending
/// could create the object twice.
#[tokio::test]
async fn written_post_is_not_retried_on_a_locally_raised_goaway() {
    let w = world("h2-localgoaway");
    let server = Server::start(&w, 200).await;
    server.goaway_below_next.store(true, Ordering::SeqCst);
    server.protocol_error.store(true, Ordering::SeqCst);
    let client = client_for(&w, server.port, "h2-localgoaway");
    get_ok(&client).await;

    let r = tokio::time::timeout(Duration::from_secs(5), post(&client, "/api/v1/pods"))
        .await
        .expect("must not hang");
    assert!(r.is_err(), "the POST must fail, got {r:?}");
    assert_eq!(server.goaway_below_hits.load(Ordering::SeqCst), 1);
    assert_eq!(server.accepts(), 1, "no retry means no new connection");
}

/// A replayed PUT or DELETE that already succeeded comes back as a spurious
/// 409 or 404; only safe methods are resent after the server may have acted.
#[tokio::test]
async fn processed_put_is_not_replayed() {
    let w = world("h2-put");
    let server = Server::start(&w, 200).await;
    let client = client_for(&w, server.port, "h2-put");
    get_ok(&client).await;

    let r = client
        .request(Method::PUT, "/die", Some("{}".to_owned()))
        .await;
    assert!(r.is_err(), "got {r:?}");
    assert_eq!(server.accepts(), 1, "no replay means no new connection");
}

/// The same failure on a GET is safe to replay, as Go's net/http does.
#[tokio::test]
async fn get_is_retried_after_the_connection_dies_mid_flight() {
    let w = world("h2-getretry");
    let server = Server::start(&w, 200).await;
    let client = client_for(&w, server.port, "h2-getretry");
    get_ok(&client).await;
    server.kill.send_modify(|g| *g += 1);
    tokio::time::sleep(Duration::from_millis(100)).await;
    get_ok(&client).await;
    assert_eq!(server.accepts(), 2);
}

/// A GOAWAY whose last-stream-id is below the POST's stream proves the
/// server never processed it, so a retry on a fresh connection loses no
/// request: the POST must succeed and reach the real server exactly once.
#[tokio::test]
async fn post_above_goaway_last_stream_id_is_retried_once() {
    let w = world("h2-goaway-below");
    let server = Server::start(&w, 200).await;
    server.goaway_below_next.store(true, Ordering::SeqCst);
    let client = client_for(&w, server.port, "h2-goaway-below");
    get_ok(&client).await;

    let (status, _) = post(&client, "/api/v1/pods").await.unwrap();
    assert!(status.is_success());
    assert_eq!(server.goaway_below_hits.load(Ordering::SeqCst), 1);
    assert_eq!(posts(&server), 1, "the retry reaches the live server once");
    assert_eq!(server.accepts(), 2);
}

/// REFUSED_STREAM guarantees the server did nothing with the stream; a
/// busy server's refusal must not turn into a failed create.
#[tokio::test]
async fn refused_stream_is_retried_even_for_post() {
    let w = world("h2-refused");
    let server = Server::start(&w, 200).await;
    let client = client_for(&w, server.port, "h2-refused");
    get_ok(&client).await;
    server.refuse.store(1, Ordering::SeqCst);

    let (status, _) = post(&client, "/api/v1/pods").await.unwrap();
    assert!(status.is_success());
    assert_eq!(
        posts(&server),
        1,
        "the refused attempt never ran, the retry did"
    );
}

/// Graceful GOAWAY(NO_ERROR) is how an apiserver drains: the request already
/// in flight must complete, and new requests must not be sent to the draining
/// connection (they would be refused) but to a fresh one.
#[tokio::test]
async fn graceful_goaway_finishes_open_streams_and_moves_new_ones() {
    let w = world("h2-drain");
    let server = Server::start(&w, 200).await;
    let client = client_for(&w, server.port, "h2-drain");
    get_ok(&client).await;

    let c = client.clone();
    let slow = tokio::spawn(async move { c.request(Method::GET, "/slow", None).await });
    wait_for("slow reached server", || {
        server.accept_for("/slow").len() == 1
    })
    .await;
    server.drain.send_modify(|g| *g += 1);
    tokio::time::sleep(Duration::from_millis(200)).await;

    get_ok(&client).await;
    assert_eq!(
        server.accepts(),
        2,
        "new request goes to a fresh connection"
    );
    assert!(!slow.is_finished());
    server.release.notify_one();
    let (status, body) = slow.await.unwrap().unwrap();
    assert!(status.is_success() && body == "ok", "{status} {body}");
}

/// A server advertising MAX_CONCURRENT_STREAMS = 0 is legal (streams queue
/// until it raises it); the dial must still succeed instead of failing every
/// time.
#[tokio::test]
async fn zero_max_concurrent_streams_does_not_fail_the_dial() {
    let w = world("h2-zero");
    let server = Server::start(&w, 0).await;
    let client = client_for(&w, server.port, "h2-zero");
    let c = client.clone();
    let queued = tokio::spawn(async move { c.request(Method::GET, "/healthz", None).await });
    wait_for("connection pooled", || client.h2.len() == 1).await;
    assert_eq!(server.accepts(), 1);
    queued.abort();
}

/// An omitted limit means unlimited (RFC 9113): everything shares one
/// connection.
#[tokio::test]
async fn omitted_max_concurrent_streams_is_unlimited() {
    let w = world("h2-omitted");
    let server = Server::start_with(&w, None).await;
    let client = client_for(&w, server.port, "h2-omitted");
    let events = Arc::new(AtomicUsize::new(0));
    let _watches = spawn_watches(&client, 150, &events);
    wait_for("150 watch events", || events.load(Ordering::SeqCst) == 150).await;
    assert_eq!(server.accepts(), 1);
}

/// A LIST that fills the 4 MiB connection window while nobody reads it must
/// not stop the driver from answering PINGs, or keepalive would kill a healthy
/// connection (and every informer on it).
#[tokio::test]
async fn unread_large_response_does_not_starve_keepalive() {
    let w = world("h2-pong");
    let server = Server::start(&w, 200).await;
    let mut client = HyperApiClient::new(
        format!("https://127.0.0.1:{}", server.port),
        kubeconfig_client(&data_kubeconfig(&tmp_dir("h2-pong"), server.port, &w))
            .unwrap()
            .connector,
        None,
    );
    client.h2_keepalive = (Duration::from_millis(30), Duration::from_millis(300));
    let held = client
        .send(
            &Method::GET,
            "/big",
            ACCEPT_JSON,
            "",
            None,
            &h2conn::Evict::default(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    get_ok(&client).await;
    assert_eq!(
        server.accepts(),
        1,
        "the connection must have survived ~30 keepalive rounds"
    );
    drop(held);
}

async fn duplex_sender(generation_tag: &str) -> (h2conn::Sender, Arc<AtomicBool>) {
    let (a, b) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move {
        let mut conn = h2::server::handshake(b).await.unwrap();
        while conn.accept().await.is_some() {}
    });
    h2conn::handshake(a, (Duration::from_secs(30), Duration::from_secs(10)))
        .await
        .unwrap_or_else(|e| panic!("{generation_tag}: {e}"))
}

/// A caller's generation can be stale if a credential reload lands after it
/// read it. Pruning with it must keep newer connections, or a straggler
/// would tear down the connection made with the new certificate and force
/// every informer to redial.
#[tokio::test]
async fn stale_generation_never_prunes_a_newer_connection() {
    let pool = h2conn::Pool::default();
    let (s5, d5) = duplex_sender("g5").await;
    drop(pool.add(s5, 5, d5));
    assert!(
        pool.claim(3).is_some(),
        "a stale claim may use the newer connection"
    );
    assert_eq!(pool.len(), 1);

    let (s3, d3) = duplex_sender("g3").await;
    drop(pool.add(s3, 3, d3));
    assert_eq!(pool.len(), 2, "a stale add must not drop generation 5");

    assert!(pool.claim(7).is_none());
    assert_eq!(pool.len(), 0, "a current claim drops everything older");
}
