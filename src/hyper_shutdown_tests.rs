//! The graceful shutdown of the hyper listeners (`default-features = false`):
//! what `listen_with_shutdown` and `listen_https_with_shutdown` do with the
//! connections they have already accepted once the signal completes.
//!
//! Every test checks the outcome from the client's side of the socket, because
//! the question is what a caller whose `main` returns after the listen future
//! would cut off. No fixed ports: each server binds `127.0.0.1:0` and reports
//! the port through the `on_bound` callback.

use crate::routing::Router;
use crate::{Application, Container, Error, HttpRequest, HttpResponse};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

/// How long the listen future may take to resolve when nothing is holding it.
const PROMPT: Duration = Duration::from_secs(3);

/// A drain window far longer than any test: a server that waits it out is the
/// failure being looked for, and [`PROMPT`] is what catches it.
const LONG_GRACE: Duration = Duration::from_secs(60);

/// A client connection, plain or TLS.
trait Conn: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Conn for T {}

/// How a test client reaches the server: over plain TCP, or over TLS trusting
/// the server's self-signed certificate.
#[derive(Clone)]
enum Client {
    Plain,
    #[cfg(feature = "self-signed-certs")]
    Tls(tokio_rustls::TlsConnector),
}

impl Client {
    async fn connect(&self, addr: SocketAddr) -> Box<dyn Conn> {
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        match self {
            Client::Plain => Box::new(tcp),
            #[cfg(feature = "self-signed-certs")]
            Client::Tls(connector) => {
                let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
                Box::new(connector.connect(name, tcp).await.expect("TLS handshake"))
            }
        }
    }
}

/// A fresh self-signed certificate: the server's config and a client that
/// trusts exactly that certificate.
#[cfg(feature = "self-signed-certs")]
fn tls_pair() -> (crate::TlsConfig, Client) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let key = rcgen::KeyPair::generate().expect("key");
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .expect("params")
        .self_signed(&key)
        .expect("cert");
    let tls =
        crate::TlsConfig::from_pem_bytes(cert.pem().as_bytes(), key.serialize_pem().as_bytes())
            .expect("tls config");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).expect("root");
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (
        tls,
        Client::Tls(tokio_rustls::TlsConnector::from(Arc::new(client))),
    )
}

/// A listener started with [`spawn`], and what the test holds to stop it.
struct Listener {
    addr: SocketAddr,
    stop: tokio::sync::oneshot::Sender<()>,
    server: JoinHandle<Result<(), Error>>,
}

/// Run the hyper listener (HTTPS when `tls` is given) until [`Listener::stop`]
/// is used, with the given drain window, and wait until it reports its address.
async fn spawn(router: Router, tls: Option<crate::TlsConfig>, grace: Duration) -> Listener {
    let app = Application::new(Container::new(), router);
    let (stop, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let (bound_tx, bound_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let addr = "127.0.0.1:0".parse().expect("addr");
        let signal = async move {
            let _ = stop_rx.await;
        };
        let on_bound = move |addr| {
            let _ = bound_tx.send(addr);
        };
        match tls {
            None => {
                app.listen_on_hyper_with(addr, signal, grace, on_bound)
                    .await
            }
            Some(tls) => {
                app.listen_https_hyper_with(addr, tls, signal, grace, on_bound)
                    .await
            }
        }
    });
    let addr = tokio::time::timeout(Duration::from_secs(5), bound_rx)
        .await
        .expect("bound within 5s")
        .expect("bind address");
    Listener { addr, stop, server }
}

/// Routes shared by the tests: `/` answers at once, `/slow` answers when
/// `release` is notified, `/hang` never answers. `entered` is notified when a
/// handler has started.
fn router(entered: &Arc<Notify>, release: &Arc<Notify>) -> Router {
    let mut router = Router::new();
    router.get("/", |_req: HttpRequest| async {
        Ok::<_, Error>(HttpResponse::ok().with_body(b"ok".to_vec()))
    });
    {
        let (entered, release) = (entered.clone(), release.clone());
        router.get("/slow", move |_req: HttpRequest| {
            let (entered, release) = (entered.clone(), release.clone());
            async move {
                entered.notify_one();
                release.notified().await;
                Ok::<_, Error>(HttpResponse::ok().with_body(b"finished".to_vec()))
            }
        });
    }
    {
        let entered = entered.clone();
        router.get("/hang", move |_req: HttpRequest| {
            let entered = entered.clone();
            async move {
                entered.notify_one();
                std::future::pending::<()>().await;
                Ok::<_, Error>(HttpResponse::ok())
            }
        });
    }
    router
}

/// Wait until the listener has taken the signal in: the drain is under way.
/// Nothing observable says so from outside, so give it a moment.
async fn let_the_signal_land() {
    tokio::time::sleep(Duration::from_millis(150)).await;
}

/// A request already being handled when the signal fires is answered in full,
/// the connection is then closed rather than kept alive, and the listen future
/// resolves `Ok` only after that.
async fn in_flight_request_completes(client: Client, tls: Option<crate::TlsConfig>) {
    let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let Listener { addr, stop, server } = spawn(router(&entered, &release), tls, LONG_GRACE).await;

    let mut conn = client.connect(addr).await;
    // Keep-alive: only a server that closes at the drain ends this read.
    conn.write_all(b"GET /slow HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .expect("write");
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("the handler started within 5s");

    stop.send(())
        .expect("listener still waiting for the signal");
    let_the_signal_land().await;
    assert!(
        !server.is_finished(),
        "the listen future resolved while a request was still in flight"
    );

    release.notify_one();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut response))
        .await
        .expect("the connection was closed within 5s of the response")
        // A TLS peer that closes without close_notify reads as an error after
        // the data; the response is what is being checked.
        .ok();
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    assert!(response.ends_with("finished"), "{response:?}");

    let served = tokio::time::timeout(PROMPT, server)
        .await
        .expect("the listen future resolved once the request was answered")
        .expect("server task");
    assert!(
        served.is_ok(),
        "a signalled shutdown is a clean exit: {served:?}"
    );
}

/// A connection that is idle between requests does not hold the shutdown for
/// the drain window: it is closed, and the listen future resolves.
async fn idle_keep_alive_does_not_hold_shutdown(client: Client, tls: Option<crate::TlsConfig>) {
    let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let Listener { addr, stop, server } = spawn(router(&entered, &release), tls, LONG_GRACE).await;

    let mut conn = client.connect(addr).await;
    conn.write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .expect("write");
    let mut seen = Vec::new();
    let mut chunk = [0u8; 256];
    while !seen.ends_with(b"ok") {
        let n = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut chunk))
            .await
            .expect("response within 5s")
            .expect("read");
        assert_ne!(n, 0, "closed before answering: {seen:?}");
        seen.extend_from_slice(&chunk[..n]);
    }

    stop.send(())
        .expect("listener still waiting for the signal");
    let start = Instant::now();
    let served = tokio::time::timeout(PROMPT, server)
        .await
        .expect("an idle connection held the shutdown")
        .expect("server task");
    assert!(served.is_ok(), "{served:?}");
    assert!(start.elapsed() < PROMPT);

    // The server closed it: end of stream (or a TLS close without
    // close_notify), not a connection left open.
    let n = tokio::time::timeout(PROMPT, conn.read(&mut chunk))
        .await
        .expect("the idle connection was left open");
    assert!(matches!(n, Ok(0) | Err(_)), "{n:?}");
}

/// A request that never finishes is cut when the drain window ends: the listen
/// future resolves with an error rather than `Ok`, and the connection is closed
/// instead of left to run on.
async fn request_that_never_finishes_is_cut_at_the_grace(
    client: Client,
    tls: Option<crate::TlsConfig>,
) {
    let grace = Duration::from_millis(400);
    let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let Listener { addr, stop, server } = spawn(router(&entered, &release), tls, grace).await;

    let mut conn = client.connect(addr).await;
    conn.write_all(b"GET /hang HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .expect("write");
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("the handler started within 5s");

    stop.send(())
        .expect("listener still waiting for the signal");
    let start = Instant::now();
    let served = tokio::time::timeout(PROMPT, server)
        .await
        .expect("a request that never finishes held the shutdown past the grace")
        .expect("server task");
    assert!(
        start.elapsed() >= grace,
        "gave up on the request before the grace ended: {:?}",
        start.elapsed()
    );
    match served {
        Err(Error::Internal(message)) => {
            assert!(message.contains("did not stop"), "{message}");
        }
        other => panic!("expected Error::Internal after the grace, got {other:?}"),
    }

    let mut rest = Vec::new();
    let read = tokio::time::timeout(PROMPT, conn.read_to_end(&mut rest))
        .await
        .expect("the stuck connection was left open after the listen future returned");
    assert!(rest.is_empty(), "{rest:?} {read:?}");
}

#[tokio::test]
async fn graceful_shutdown_lets_an_in_flight_request_complete() {
    in_flight_request_completes(Client::Plain, None).await;
}

#[tokio::test]
async fn graceful_shutdown_does_not_wait_for_an_idle_keep_alive_connection() {
    idle_keep_alive_does_not_hold_shutdown(Client::Plain, None).await;
}

#[tokio::test]
async fn graceful_shutdown_cuts_a_request_that_never_finishes_at_the_grace() {
    request_that_never_finishes_is_cut_at_the_grace(Client::Plain, None).await;
}

#[cfg(feature = "self-signed-certs")]
#[tokio::test]
async fn graceful_https_shutdown_lets_an_in_flight_request_complete() {
    let (tls, client) = tls_pair();
    in_flight_request_completes(client, Some(tls)).await;
}

#[cfg(feature = "self-signed-certs")]
#[tokio::test]
async fn graceful_https_shutdown_does_not_wait_for_an_idle_keep_alive_connection() {
    let (tls, client) = tls_pair();
    idle_keep_alive_does_not_hold_shutdown(client, Some(tls)).await;
}

#[cfg(feature = "self-signed-certs")]
#[tokio::test]
async fn graceful_https_shutdown_cuts_a_request_that_never_finishes_at_the_grace() {
    let (tls, client) = tls_pair();
    request_that_never_finishes_is_cut_at_the_grace(client, Some(tls)).await;
}

/// A peer that connects and never starts the TLS handshake is not a request in
/// flight: it does not hold the shutdown for the drain window.
#[cfg(feature = "self-signed-certs")]
#[tokio::test]
async fn graceful_https_shutdown_does_not_wait_for_a_stalled_handshake() {
    let (tls, _client) = tls_pair();
    let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let Listener { addr, stop, server } =
        spawn(router(&entered, &release), Some(tls), LONG_GRACE).await;

    let _stalled = tokio::net::TcpStream::connect(addr).await.expect("connect");
    // Let the listener accept it and start the handshake.
    let_the_signal_land().await;

    stop.send(())
        .expect("listener still waiting for the signal");
    let served = tokio::time::timeout(PROMPT, server)
        .await
        .expect("a stalled handshake held the shutdown")
        .expect("server task");
    assert!(served.is_ok(), "{served:?}");
}
