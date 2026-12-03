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
    acceptor: Arc<Mutex<TlsAcceptor>>,
}

impl Server {
    async fn start(w: &World, max_streams: u32) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let s = Self {
            port,
            accepts: Arc::default(),
            seen: Arc::default(),
            kill: tokio::sync::watch::channel(0).0,
            stall_next: Arc::default(),
            acceptor: Arc::new(Mutex::new(w.acceptor_alpn(&[b"h2"]))),
        };
        let (accepts, seen, kill, stall, acceptor) = (
            s.accepts.clone(),
            s.seen.clone(),
            s.kill.clone(),
            s.stall_next.clone(),
            s.acceptor.clone(),
        );
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                accepts.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.lock().unwrap().clone();
                let (seen, mut kill) = (seen.clone(), kill.subscribe());
                let stall = stall.swap(false, Ordering::SeqCst);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut conn = h2::server::Builder::new()
                        .max_concurrent_streams(max_streams)
                        .handshake::<_, bytes::Bytes>(tls)
                        .await
                        .unwrap();
                    if stall {
                        return std::future::pending().await;
                    }
                    loop {
                        tokio::select! {
                            next = conn.accept() => {
                                let Some(Ok((req, respond))) = next else { return };
                                tokio::spawn(handle(req, respond, seen.clone()));
                            }
                            _ = kill.changed() => {
                                conn.abrupt_shutdown(h2::Reason::INTERNAL_ERROR);
                                std::future::poll_fn(|cx| conn.poll_closed(cx)).await.ok();
                                return;
                            }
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
    seen: Arc<Mutex<Vec<(String, String)>>>,
) {
    let accept = req
        .headers()
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let path = req.uri().path_and_query().unwrap().to_string();
    seen.lock().unwrap().push((path.clone(), accept.clone()));
    let ok = hyper::Response::builder().status(200).body(()).unwrap();
    if path.contains("watch=true") {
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
