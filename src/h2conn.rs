//! Shared HTTP/2 connections: every request and watch is a stream on one
//! connection, so a watch costs a few hundred bytes instead of a TCP + TLS
//! connection with its buffers.
//!
//! h2 queues a stream opened beyond the server's `MAX_CONCURRENT_STREAMS`
//! until another closes. For a watch that is forever, so the pool counts open
//! streams itself against the limit the server advertised in SETTINGS and
//! opens another connection instead.

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use hyper::body::{Body, Frame};
use hyper::Request;
use tracing::{debug, warn};

/// More connections than this means something else is wrong; past it a stream
/// queues on the least loaded connection rather than opening yet another.
pub(crate) const MAX_CONNS: usize = 16;

/// Idle-connection probing. An unanswered PING closes the connection, which
/// errors every stream on it so watchers reconnect; without it a half-open
/// socket would hold all of them until their frame idle timeout, and every
/// reconnect would land on the same dead connection.
pub(crate) const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
pub(crate) const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

const STREAM_WINDOW: u32 = 1 << 20;
const CONN_WINDOW: u32 = 4 << 20;

pub(crate) type Sender = h2::client::SendRequest<Bytes>;

struct Entry {
    sender: Sender,
    generation: u64,
    active: Arc<AtomicUsize>,
    dead: Arc<AtomicBool>,
}

#[derive(Default)]
pub(crate) struct Pool {
    conns: Mutex<Vec<Entry>>,
    /// Serialises opening, so a burst of first requests shares one new
    /// connection instead of each dialling its own.
    pub(crate) opening: tokio::sync::Mutex<()>,
    /// The last handshake negotiated HTTP/1.1; skip `opening` then, since
    /// HTTP/1.1 connections are not shared.
    pub(crate) h1_server: AtomicBool,
}

/// A reserved stream on a connection; releases the connection's capacity when
/// dropped (the response body finished, was dropped, or the send failed).
pub(crate) struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(crate) struct Claim {
    sender: Sender,
    slot: Slot,
    dead: Arc<AtomicBool>,
    pub(crate) generation: u64,
}

/// The connection a bounded call last used. A call that times out cannot tell
/// a slow server from a blackholed connection, and the connection would keep
/// receiving new streams until keepalive notices (~40s by default). `evict`
/// marks it dead so the pool drops it on the next claim and the retry dials
/// fresh. Streams already open on it keep running.
#[derive(Default)]
pub(crate) struct Evict(Mutex<Option<Arc<AtomicBool>>>);

impl Evict {
    pub(crate) fn record(&self, claim: &Claim) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(claim.dead.clone());
    }

    pub(crate) fn evict(&self) {
        if let Some(dead) = &*self.0.lock().unwrap_or_else(|e| e.into_inner()) {
            dead.store(true, Ordering::SeqCst);
        }
    }
}

pub(crate) struct SendError {
    err: h2::Error,
    /// The request may have reached the server.
    written: bool,
}

impl SendError {
    /// Replaying is safe when the server cannot have acted on the request: it
    /// never left, or the server refused the stream (REFUSED_STREAM), or its
    /// GOAWAY named a last-stream-id below this stream. h2 fails a stream with
    /// the peer's GOAWAY only in that last case; streams at or below the id
    /// end with a broken-pipe I/O error once the connection closes. Otherwise
    /// only a replayable method may go again.
    pub(crate) fn can_retry(&self, replayable: bool) -> bool {
        !self.written
            || replayable
            || (self.err.is_remote()
                && (self.err.is_go_away() || self.err.reason() == Some(h2::Reason::REFUSED_STREAM)))
    }

    pub(crate) fn into_error(self) -> anyhow::Error {
        anyhow::Error::new(self.err)
    }
}

fn poll_ready_now(sender: &mut Sender) -> Poll<Result<(), h2::Error>> {
    sender.poll_ready(&mut Context::from_waker(Waker::noop()))
}

impl Pool {
    pub(crate) fn len(&self) -> usize {
        self.conns.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    #[cfg(test)]
    pub(crate) fn active(&self) -> usize {
        let conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        conns.iter().map(|c| c.active.load(Ordering::SeqCst)).sum()
    }

    /// Drops connections that are closed, going away, or made with TLS
    /// material older than `generation`. In-flight streams on them run to the
    /// end. A caller's generation can be stale (a reload landed after it read
    /// it), so newer connections are never dropped.
    fn prune(conns: &mut Vec<Entry>, generation: u64) {
        conns.retain_mut(|c| {
            c.generation >= generation
                && !c.dead.load(Ordering::SeqCst)
                && !matches!(poll_ready_now(&mut c.sender), Poll::Ready(Err(_)))
        });
    }

    fn reserve(c: &Entry) -> Claim {
        c.active.fetch_add(1, Ordering::SeqCst);
        Claim {
            sender: c.sender.clone(),
            slot: Slot(c.active.clone()),
            dead: c.dead.clone(),
            generation: c.generation,
        }
    }

    /// A stream on a connection that is under the server's stream limit.
    pub(crate) fn claim(&self, generation: u64) -> Option<Claim> {
        let mut conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune(&mut conns, generation);
        conns
            .iter()
            .find(|c| c.active.load(Ordering::SeqCst) < c.sender.current_max_send_streams())
            .map(Self::reserve)
    }

    /// A stream on the least loaded connection, over the limit: h2 queues it
    /// until a stream closes.
    pub(crate) fn claim_queued(&self, generation: u64) -> Option<Claim> {
        let mut conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune(&mut conns, generation);
        conns
            .iter()
            .min_by_key(|c| c.active.load(Ordering::SeqCst))
            .map(Self::reserve)
    }

    /// Adds a freshly handshaken connection and reserves a stream on it.
    pub(crate) fn add(&self, sender: Sender, generation: u64, dead: Arc<AtomicBool>) -> Claim {
        let entry = Entry {
            sender,
            generation,
            active: Arc::new(AtomicUsize::new(0)),
            dead,
        };
        let claim = Self::reserve(&entry);
        let mut conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune(&mut conns, generation);
        conns.push(entry);
        claim
    }
}

/// Handshakes on `io`, waits for the server's SETTINGS, and spawns the
/// connection driver with keepalive. h2 assumes no stream limit until
/// SETTINGS arrive, so a first PING is answered before the connection is
/// shared: the server sends SETTINGS before it can answer. A limit the server
/// omits stays unlimited and a limit of 0 stays 0 (streams queue in h2).
pub(crate) async fn handshake<T>(
    io: T,
    keepalive: (Duration, Duration),
) -> anyhow::Result<(Sender, Arc<AtomicBool>)>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use anyhow::Context as _;
    let (sender, mut conn) = h2::client::Builder::new()
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONN_WINDOW)
        .handshake::<_, Bytes>(io)
        .await
        .context("HTTP/2 handshake")?;
    let mut ping = conn.ping_pong();
    let dead = Arc::new(AtomicBool::new(false));
    let flag = dead.clone();
    let (settled_tx, settled_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let keepalive_loop = async {
            let Some(ping) = ping.as_mut() else {
                return std::future::pending::<()>().await;
            };
            let mut settled = Some(settled_tx);
            loop {
                match tokio::time::timeout(keepalive.1, ping.ping(h2::Ping::opaque())).await {
                    Ok(Ok(_)) => {}
                    _ => return,
                }
                if let Some(tx) = settled.take() {
                    let _ = tx.send(());
                }
                tokio::time::sleep(keepalive.0).await;
            }
        };
        tokio::select! {
            r = &mut conn => {
                if let Err(e) = r {
                    debug!("HTTP/2 connection ended: {e}");
                }
            }
            () = keepalive_loop => {
                warn!("HTTP/2 connection did not answer PING within {:?}; closing it", keepalive.1);
            }
        }
        flag.store(true, Ordering::SeqCst);
    });
    settled_rx
        .await
        .map_err(|_| anyhow::anyhow!("HTTP/2 connection closed before SETTINGS"))?;
    Ok((sender, dead))
}

impl Claim {
    /// Sends the request and waits for the response head. The returned body
    /// keeps the stream reserved until it is dropped.
    pub(crate) async fn send(
        mut self,
        req: Request<()>,
        body: Bytes,
    ) -> Result<(hyper::http::response::Parts, RecvBody), SendError> {
        let end = body.is_empty();
        let (resp, mut stream) = self
            .sender
            .send_request(req, end)
            .map_err(|err| SendError {
                err,
                written: false,
            })?;
        if !end {
            stream.send_data(body, true).map_err(|err| SendError {
                err,
                written: false,
            })?;
        }
        let resp = resp.await.map_err(|err| SendError { err, written: true })?;
        let (parts, recv) = resp.into_parts();
        Ok((
            parts,
            RecvBody {
                recv,
                _slot: self.slot,
            },
        ))
    }
}

/// A response body read from an HTTP/2 stream.
pub(crate) struct RecvBody {
    recv: h2::RecvStream,
    _slot: Slot,
}

impl Body for RecvBody {
    type Data = Bytes;
    type Error = h2::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, h2::Error>>> {
        match std::task::ready!(self.recv.poll_data(cx)) {
            Some(Ok(data)) => {
                let _ = self.recv.flow_control().release_capacity(data.len());
                Poll::Ready(Some(Ok(Frame::data(data))))
            }
            Some(Err(e)) => Poll::Ready(Some(Err(e))),
            None => Poll::Ready(None),
        }
    }
}
