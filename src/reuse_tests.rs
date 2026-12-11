use super::reload_tests::{data_kubeconfig, file_kubeconfig, tmp_dir, world, World};
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Mode {
    /// Answer every request on a connection until the client leaves.
    KeepAlive,
    /// Answer the first request on a connection, then close it after a pause
    /// without a `Connection: close` header: an idle timeout on the server.
    CloseIdle,
    /// Answer the first request on a connection; read the second and hang up
    /// without answering, as a server that closed the socket while the
    /// client's next request was in flight.
    DropSecond,
    /// Answer every request with `429` and `Retry-After: 7`.
    Throttled,
}

#[derive(Default)]
pub(crate) struct Counts {
    pub(crate) accepts: AtomicUsize,
    pub(crate) requests: AtomicUsize,
}

async fn serve(w: &World, mode: Mode) -> (u16, Arc<Counts>) {
    serve_with(Arc::new(std::sync::Mutex::new(w.acceptor())), mode).await
}

/// Like [`serve`], but the TLS identity is read from `acceptor` at each accept
/// so a test can rotate the server while pooled connections stay open.
pub(crate) async fn serve_with(
    acceptor: Arc<std::sync::Mutex<TlsAcceptor>>,
    mode: Mode,
) -> (u16, Arc<Counts>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let counts = Arc::new(Counts::default());
    let c = counts.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            c.accepts.fetch_add(1, Ordering::SeqCst);
            let (acceptor, c) = (acceptor.lock().unwrap().clone(), c.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut served = 0;
                let mut buf = Vec::new();
                loop {
                    let head_end = loop {
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p + 4;
                        }
                        let mut chunk = [0u8; 4096];
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_lowercase();
                    let body_len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .map_or(0, |v| v.trim().parse().unwrap());
                    while buf.len() < head_end + body_len {
                        let mut chunk = [0u8; 4096];
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    buf.drain(..head_end + body_len);
                    c.requests.fetch_add(1, Ordering::SeqCst);
                    if mode == Mode::DropSecond && served == 1 {
                        return;
                    }
                    let _ = tls
                        .write_all(
                            if mode == Mode::Throttled {
                                &b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 7\r\nContent-Length: 2\r\n\r\nno"[..]
                            } else {
                                &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"[..]
                            },
                        )
                        .await;
                    served += 1;
                    if mode == Mode::CloseIdle {
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        let _ = tls.shutdown().await;
                        return;
                    }
                }
            });
        }
    });
    (port, counts)
}

fn client_for(w: &World, port: u16, tag: &str) -> HyperApiClient {
    let dir = tmp_dir(tag);
    let kc = data_kubeconfig(&dir, port, w);
    kubeconfig_client(&kc).unwrap()
}

async fn get(c: &HyperApiClient) -> anyhow::Result<()> {
    let (status, body) = c.request(Method::GET, "/healthz", None).await?;
    anyhow::ensure!(status.is_success() && body == "ok", "got {status} {body}");
    Ok(())
}

/// Every request on its own connection costs a getaddrinfo, a TCP connect and
/// a TLS handshake; a controller polling the apiserver pays that continuously.
#[tokio::test]
async fn sequential_requests_share_one_connection() {
    let w = world("reuse-seq");
    let (port, counts) = serve(&w, Mode::KeepAlive).await;
    let client = client_for(&w, port, "reuse-seq");
    for _ in 0..10 {
        get(&client).await.unwrap();
    }
    assert_eq!(counts.requests.load(Ordering::SeqCst), 10);
    assert_eq!(
        counts.accepts.load(Ordering::SeqCst),
        1,
        "10 sequential requests must ride one connection"
    );
}

/// Servers and proxies close idle keep-alive connections; the next request
/// must not surface that as an error to the controller.
#[tokio::test]
async fn connection_closed_by_server_while_idle_is_replaced() {
    let w = world("reuse-idle");
    let (port, counts) = serve(&w, Mode::CloseIdle).await;
    let client = client_for(&w, port, "reuse-idle");
    get(&client).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    get(&client).await.unwrap();
    assert_eq!(counts.accepts.load(Ordering::SeqCst), 2);
}

/// The server hangs up exactly as the next request is sent, so the client
/// cannot know in advance: an idempotent GET is safe to resend and must be.
#[tokio::test]
async fn get_is_retried_on_a_fresh_connection_when_pooled_one_dies_mid_request() {
    let w = world("reuse-retry");
    let (port, counts) = serve(&w, Mode::DropSecond).await;
    let client = client_for(&w, port, "reuse-retry");
    get(&client).await.unwrap();
    get(&client)
        .await
        .expect("GET must be resent on a new connection");
    assert_eq!(counts.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(
        counts.requests.load(Ordering::SeqCst),
        3,
        "second GET must first go out on the pooled connection, then be resent"
    );
}

/// A POST that may already have reached the server must never be resent:
/// the retry could create the object twice.
#[tokio::test]
async fn post_is_not_resent_after_pooled_connection_dies_mid_request() {
    let w = world("reuse-post");
    let (port, counts) = serve(&w, Mode::DropSecond).await;
    let client = client_for(&w, port, "reuse-post");
    get(&client).await.unwrap();
    let r = client
        .request(Method::POST, "/api/v1/pods", Some("{}".to_owned()))
        .await;
    assert!(r.is_err(), "the lost POST must surface, not be replayed");
    assert_eq!(
        counts.requests.load(Ordering::SeqCst),
        2,
        "server saw the POST once and nothing else"
    );
    assert_eq!(counts.accepts.load(Ordering::SeqCst), 1);
}

/// A peer that accepts TCP but never completes TLS must not hold a watch
/// reconnect loop for the full request budget.
#[tokio::test]
async fn watch_connect_to_stalled_peer_times_out_at_connect_timeout() {
    let w = world("reuse-stall");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        std::future::pending::<()>().await;
        drop(stream);
    });
    let mut client = client_for(&w, port, "reuse-stall");
    client.connect_timeout = Duration::from_millis(100);
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        client.watch_stream("/api/v1/pods?watch=true", |_| {}),
    )
    .await
    .expect("watch connect must fail at the connect timeout, not the 30s request budget");
    let msg = format!("{:#}", r.unwrap_err());
    assert!(msg.contains("timed out"), "got: {msg}");
}

/// After a CA + client-cert rotation a pooled connection still carries the
/// old session, so a client that reused it would keep talking under revoked
/// material until the server dropped it. The next request must handshake
/// afresh with the reloaded files.
#[tokio::test]
async fn rotation_on_disk_drops_pooled_connection_and_reconnects_with_new_material() {
    let (a, b) = (world("pool-a"), world("pool-b"));
    let dir = tmp_dir("pool-rotate");
    a.write_files(&dir);
    let acceptor = Arc::new(std::sync::Mutex::new(a.acceptor()));
    let (port, counts) = serve_with(acceptor.clone(), Mode::KeepAlive).await;
    let reload = Duration::from_millis(50);
    let client = kubeconfig_client_with_reload(&file_kubeconfig(&dir, port), Some(reload)).unwrap();

    get(&client).await.unwrap();
    get(&client).await.unwrap();
    assert_eq!(
        counts.accepts.load(Ordering::SeqCst),
        1,
        "precondition: the pool is in use before rotation"
    );

    *acceptor.lock().unwrap() = b.acceptor();
    b.write_files(&dir);
    tokio::time::sleep(reload * 3).await;

    get(&client)
        .await
        .expect("request after rotation must use the new CA and client cert");
    assert_eq!(
        counts.accepts.load(Ordering::SeqCst),
        2,
        "the pooled connection from the old generation must not be reused"
    );
    get(&client).await.unwrap();
    assert_eq!(
        counts.accepts.load(Ordering::SeqCst),
        2,
        "the new-generation connection is pooled again"
    );
}

/// The KCM backs off on 429 by the server's `Retry-After`; if the header is
/// dropped it can only hammer the apiserver at its own cadence.
#[tokio::test]
async fn request_response_exposes_headers_and_legacy_methods_agree() {
    let w = world("resp-headers");
    let (port, _) = serve(&w, Mode::Throttled).await;
    let c = client_for(&w, port, "resp-headers");

    let r = c
        .request_response(
            Method::GET,
            "/healthz",
            None,
            "application/json",
            ACCEPT_JSON,
            REQUEST_TIMEOUT,
        )
        .await
        .unwrap();
    assert_eq!(r.status, hyper::StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.headers.get("retry-after").unwrap(), "7");
    assert_eq!(r.body, "no");

    let (status, body) = c.request(Method::GET, "/healthz", None).await.unwrap();
    assert_eq!((status, body.as_str()), (r.status, r.body.as_str()));
}
