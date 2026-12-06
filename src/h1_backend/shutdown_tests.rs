//! Stopping the `armature-h1` serve path: by dropping or aborting the future
//! that serves, and by the graceful signal.
//!
//! The server's workers are OS threads, so "the future is gone" and "the
//! server has stopped" are two different facts. Every test here checks the
//! second one from outside: the runtime shuts down without waiting on the
//! server, and the port can be bound again, which it cannot be while any
//! worker still holds its listener.
//!
//! No fixed ports: each server binds `127.0.0.1:0` and reports the port it got
//! through `serve_bound`'s callback.

use crate::application::ServeState;
use crate::h1_backend::serve::{h1_config, serve_bound};
use crate::pipeline::PipelineConfig;
use crate::route_cache::OptimizedRouter;
use crate::routing::{Route, Router};
use crate::traits::HttpMethod;
use crate::{Error, HttpRequest, HttpResponse};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

/// How long a stopped server may take to let go of its port.
const STOP_BOUND: Duration = Duration::from_secs(1);

/// How long a runtime may take to shut down around an aborted serve task.
///
/// Looser than [`STOP_BOUND`] because a loaded CI machine can stall a thread
/// for a second, and still far below the failure it guards against: a server
/// parked in the blocking pool made `shutdown_timeout` run out its whole 5 s
/// deadline.
const RUNTIME_SHUTDOWN_BOUND: Duration = Duration::from_secs(3);

async fn ok(_req: HttpRequest) -> Result<HttpResponse, Error> {
    Ok(HttpResponse::ok().with_body(b"ok".to_vec()))
}

fn state() -> ServeState {
    let mut router = Router::new();
    router.add_route(Route::new(HttpMethod::GET, "/", ok));
    ServeState::for_test(
        Arc::new(OptimizedRouter::from_router(&router)),
        crate::application::DEFAULT_MAX_BODY_SIZE,
    )
}

fn config() -> armature_h1::Config {
    let state = state();
    // More than one worker, so "every worker stopped" means something.
    h1_config(
        "127.0.0.1:0".parse().expect("addr"),
        &PipelineConfig::default(),
        state.max_body_size(),
        Some(4),
    )
}

/// Spawn `serve_bound` for `cfg` and wait until it reports its address.
async fn spawn_server(cfg: armature_h1::Config) -> (SocketAddr, JoinHandle<Result<(), Error>>) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut tx = Some(tx);
        serve_bound(cfg, state(), None, move |addr, _| {
            let _ = tx.take().expect("bound once").send(addr);
        })
        .await
    });
    let addr = tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .expect("server bound within 5s")
        .expect("bind address");
    (addr, task)
}

/// One plaintext `GET /`, bounded, returning the raw response.
async fn get(addr: SocketAddr) -> String {
    let exchange = async {
        let mut s = tokio::net::TcpStream::connect(addr).await?;
        s.write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
            .await?;
        let mut out = Vec::new();
        s.read_to_end(&mut out).await?;
        std::io::Result::Ok(String::from_utf8_lossy(&out).into_owned())
    };
    tokio::time::timeout(Duration::from_secs(5), exchange)
        .await
        .expect("response within 5s")
        .expect("exchange")
}

/// Poll until `addr` can be bound again, failing after [`STOP_BOUND`].
///
/// A listener still open on the port makes the bind fail on every platform
/// this runs on, so success means every worker has dropped its listener.
fn assert_port_freed(addr: SocketAddr) {
    let start = Instant::now();
    loop {
        match std::net::TcpListener::bind(addr) {
            Ok(_) => return,
            Err(e) if start.elapsed() >= STOP_BOUND => panic!(
                "port {} still held {:?} after the server was stopped: {e}",
                addr.port(),
                start.elapsed()
            ),
            Err(_) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}

fn current_thread_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

/// Abort the serving task, then shut the runtime down with a generous
/// deadline, and require that neither waits on the server.
///
/// This is the shape of a test that serves from a task and aborts it on the
/// way out: the abort lands after `block_on` has returned, so the task's
/// future is only dropped when the runtime shuts down. A server parked in the
/// runtime's blocking pool makes `shutdown_timeout` wait out its whole
/// deadline first, because tokio drains the blocking pool before it drops the
/// tasks, and the drop of the task is what signals the server to stop.
fn abort_then_shut_down(rt: tokio::runtime::Runtime, task: JoinHandle<Result<(), Error>>) {
    task.abort();
    let start = Instant::now();
    rt.shutdown_timeout(Duration::from_secs(5));
    let took = start.elapsed();
    assert!(
        took < RUNTIME_SHUTDOWN_BOUND,
        "runtime shutdown took {took:?}: it waited on the server instead of \
         dropping the aborted task that would stop it"
    );
}

#[test]
fn aborting_the_serve_task_lets_the_runtime_shut_down_and_frees_the_port() {
    let rt = current_thread_runtime();
    let (addr, task) = rt.block_on(async {
        let (addr, task) = spawn_server(config()).await;
        let response = get(addr).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
        (addr, task)
    });
    abort_then_shut_down(rt, task);
    assert_port_freed(addr);
}

/// The same over TLS: `listen_https_on` runs the same serve path with a rustls
/// config on it, so it must stop the same way.
#[cfg(feature = "self-signed-certs")]
#[test]
fn aborting_the_https_serve_task_lets_the_runtime_shut_down_and_frees_the_port() {
    let tls = crate::TlsConfig::self_signed(&["localhost", "127.0.0.1"]).expect("cert");
    let rt = current_thread_runtime();
    let (addr, task) = rt.block_on(async {
        let (addr, task) = spawn_server(config().with_tls(tls.server_config)).await;
        // A TCP connect proves the TLS listener is up without a TLS client.
        tokio::net::TcpStream::connect(addr).await.expect("connect");
        (addr, task)
    });
    abort_then_shut_down(rt, task);
    assert_port_freed(addr);
}

/// Aborting and awaiting the task on a multi-threaded runtime, the shape of a
/// `select!` that drops `listen_on` when another branch wins: the server must
/// let go of its port within the bound, with the runtime still running.
#[test]
fn dropping_the_serve_future_stops_every_worker() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let (addr, task) = spawn_server(config()).await;
        for _ in 0..16 {
            let response = get(addr).await;
            assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
        }
        task.abort();
        assert!(task.await.expect_err("aborted").is_cancelled());
        tokio::task::spawn_blocking(move || assert_port_freed(addr))
            .await
            .expect("port check");
    });
}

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

/// What `listen_with_shutdown` is started with, and what the test holds to
/// stop it.
struct Graceful {
    addr: SocketAddr,
    handle: armature_h1::ServerHandle,
    stop: tokio::sync::oneshot::Sender<()>,
    server: JoinHandle<Result<(), Error>>,
}

/// Run the application's graceful listener (HTTPS when `tls` is given) until
/// [`Graceful::stop`] is used, and wait until it reports its address.
async fn spawn_graceful(app: crate::Application, tls: Option<crate::TlsConfig>) -> Graceful {
    let (stop, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let (bound_tx, bound_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut bound_tx = Some(bound_tx);
        let addr = "127.0.0.1:0".parse().expect("addr");
        let signal = async move {
            let _ = stop_rx.await;
        };
        let on_bound = move |addr, handle| {
            let _ = bound_tx.take().expect("bound once").send((addr, handle));
        };
        match tls {
            None => app.listen_on_h1_until(addr, signal, on_bound).await,
            Some(tls) => {
                app.listen_https_h1_until(addr, tls, false, signal, on_bound)
                    .await
            }
        }
    });
    let (addr, handle) = tokio::time::timeout(Duration::from_secs(5), bound_rx)
        .await
        .expect("bound within 5s")
        .expect("bind address");
    Graceful {
        addr,
        handle,
        stop,
        server,
    }
}

/// A request already being handled when the signal fires is answered in full,
/// and the listen future resolves `Ok` only after that, with every worker
/// stopped. Shared by the plain and TLS tests.
async fn graceful_shutdown_completes_an_in_flight_request(
    client: Client,
    tls: Option<crate::TlsConfig>,
) {
    use crate::{Application, Container};
    use tokio::sync::Notify;

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let mut router = Router::new();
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
    let Graceful {
        addr,
        handle,
        stop,
        server,
    } = spawn_graceful(Application::new(Container::new(), router), tls).await;

    let mut conn = client.connect(addr).await;
    conn.write_all(b"GET /slow HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .expect("write");
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("the handler started within 5s");

    stop.send(())
        .expect("server still listening for the signal");
    let start = Instant::now();
    while !handle.is_shutting_down() {
        assert!(
            start.elapsed() < STOP_BOUND,
            "the signal never reached the server"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        !server.is_finished(),
        "the listen future resolved while a request was still in flight"
    );

    release.notify_one();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut response))
        .await
        .expect("response within 5s")
        // A TLS peer that closes without close_notify reads as an error after
        // the data; the response is what is being checked.
        .ok();
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    assert!(response.ends_with("finished"), "{response:?}");

    let served = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("the listen future resolved within 5s of the drain")
        .expect("server task");
    assert!(
        served.is_ok(),
        "a signalled shutdown is a clean exit: {served:?}"
    );
    tokio::task::spawn_blocking(move || assert_port_freed(addr))
        .await
        .expect("port check");
}

fn multi_thread_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime")
}

/// `listen_with_shutdown`'s signal stops the server gracefully.
#[test]
fn graceful_shutdown_lets_an_in_flight_request_complete() {
    multi_thread_runtime().block_on(graceful_shutdown_completes_an_in_flight_request(
        Client::Plain,
        None,
    ));
}

/// The same over TLS, which is what `listen_https_with_shutdown` serves.
#[cfg(feature = "self-signed-certs")]
#[test]
fn graceful_https_shutdown_lets_an_in_flight_request_complete() {
    let (tls, client) = tls_pair();
    multi_thread_runtime().block_on(graceful_shutdown_completes_an_in_flight_request(
        client,
        Some(tls),
    ));
}

/// The public `listen_https_with_shutdown`, end to end: it serves a TLS
/// request, stops when the signal completes, and lets go of its port.
#[cfg(feature = "self-signed-certs")]
#[test]
fn listen_https_with_shutdown_serves_until_the_signal_then_frees_the_port() {
    use crate::{Application, Container};

    let (tls, client) = tls_pair();
    multi_thread_runtime().block_on(async {
        // No callback on the public method, so choose the port up front.
        let addr = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe");
            probe.local_addr().expect("addr")
        };
        let mut router = Router::new();
        router.get("/", ok);
        let (stop, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(
            Application::new(Container::new(), router).listen_https_with_shutdown(
                addr,
                tls,
                async move {
                    let _ = stop_rx.await;
                },
            ),
        );

        let start = Instant::now();
        let mut conn = loop {
            match tokio::net::TcpStream::connect(addr).await {
                Ok(_) => break client.connect(addr).await,
                Err(e) => {
                    assert!(start.elapsed() < Duration::from_secs(5), "never bound: {e}");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        };
        conn.write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
            .await
            .expect("write");
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut response))
            .await
            .expect("response within 5s")
            .ok();
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");

        stop.send(())
            .expect("server still listening for the signal");
        let served = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("the listen future resolved within 5s of the signal")
            .expect("server task");
        assert!(served.is_ok(), "{served:?}");
        tokio::task::spawn_blocking(move || assert_port_freed(addr))
            .await
            .expect("port check");
    });
}

/// An idle keep-alive connection must not hold the shutdown for the whole
/// drain window.
///
/// A client that has had its answer and is waiting for a next request that
/// will never come is the common case at shutdown (browsers and pooled HTTP
/// clients keep connections open). `armature-h1` before 0.7.2 treated it as in
/// flight and waited out `shutdown_grace` (10 s) for it; 0.7.2 closes it at
/// once. Needs that version: against `armature-h1` 0.7.1 from crates.io this
/// test fails.
#[test]
fn graceful_shutdown_does_not_wait_for_an_idle_keep_alive_connection() {
    use crate::{Application, Container};

    multi_thread_runtime().block_on(async {
        let mut router = Router::new();
        router.get("/", ok);
        let Graceful {
            addr, stop, server, ..
        } = spawn_graceful(Application::new(Container::new(), router), None).await;

        // A keep-alive exchange, read to the end of its body, so the
        // connection is idle by the time the signal fires.
        let mut conn = Client::Plain.connect(addr).await;
        conn.write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
            .await
            .expect("write");
        let mut seen = Vec::new();
        let mut chunk = [0u8; 512];
        while !seen.ends_with(b"ok") {
            let n = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut chunk))
                .await
                .expect("response within 5s")
                .expect("read");
            assert_ne!(n, 0, "closed before answering: {seen:?}");
            seen.extend_from_slice(&chunk[..n]);
        }
        let seen = String::from_utf8_lossy(&seen);
        assert!(seen.starts_with("HTTP/1.1 200"), "{seen:?}");

        let start = Instant::now();
        stop.send(())
            .expect("server still listening for the signal");
        let served = tokio::time::timeout(Duration::from_secs(30), server)
            .await
            .expect("the listen future resolved within 30s")
            .expect("server task");
        let took = start.elapsed();
        assert!(served.is_ok(), "{served:?}");
        assert!(
            took < Duration::from_secs(1),
            "shutdown waited {took:?} for an idle keep-alive connection"
        );

        // The server closed its end rather than leaving the peer hanging.
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut rest))
            .await
            .expect("EOF within 5s")
            .expect("read");
    });
}
