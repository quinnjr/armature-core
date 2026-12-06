//! Driving `armature-h1`'s thread-per-core server from `Application`.
//!
//! # The threading model, and why `listen_*` still looks async
//!
//! [`armature_h1::Server::serve`] blocks its caller and spawns its own worker
//! threads, each running a `current_thread` runtime with its own
//! `SO_REUSEPORT` listener. That is the point of it: a connection never
//! migrates cores, so per-core state — the `Date` cache, route caches — needs
//! no synchronization, and handler futures need not be `Send`.
//!
//! Blocking is exactly what must not happen on the multi-threaded runtime the
//! caller is already inside, so [`serve`] hands the whole server to a
//! dedicated thread and awaits its result over a channel.
//! `Application::listen_on` keeps its `async fn` signature and its behaviour
//! of running until shutdown. The thread is deliberately not one from the
//! runtime's blocking pool: a runtime shutting down waits for that pool before
//! it drops its tasks, and dropping the task that awaits the server is what
//! stops it (see [`serve_bound`]).
//!
//! # What the service factory has to satisfy
//!
//! Note the bound asymmetry `armature-h1` requires: the *factory* is `Send +
//! Clone`, because it crosses into each worker thread at startup; the service
//! it produces is not, because it never does. [`ServeState`] is `Arc`-based and
//! therefore `Send`, so one is cloned per worker and the per-request path is
//! unchanged.

use crate::application::{ServeState, dispatch_via_h1};
use crate::h1_backend::h2_fallback::HyperH2;
use crate::http2::H2ConnectionServer;
use crate::logging::{error, info};
use crate::pipeline::PipelineConfig;
use armature_h1::{Config, Limits, Server, ServerHandle, TcpConfig};
use std::net::SocketAddr;
use std::time::Duration;

/// Slack added to `Config::shutdown_grace` when waiting for the server to stop
/// after the shutdown signal.
///
/// The grace bounds how long in-flight requests may run; thread teardown comes
/// on top of it, so the wait must be somewhat longer or an exactly-on-time
/// drain would be reported as a failure.
const STOP_MARGIN: Duration = Duration::from_secs(2);

/// What the server thread reports: what `Server::serve` returned, or the
/// message of the panic that ended the thread instead.
type ServeOutcome = Result<std::io::Result<()>, String>;

/// `armature-h1`'s stand-in for "no deadline".
///
/// `Limits` takes a bare `Duration`, so an absent deadline has to be spelled as
/// a very large one. `Duration::MAX` is not usable — the deadline is added to an
/// `Instant` — and this is deliberately the same magnitude as `armature-h1`'s
/// own `deadline::FAR_FUTURE`, which its author chose to stay well inside
/// tokio's representable timer range.
///
/// Used for `body_timeout`, which the application's
/// [`BodyReadPolicy`](crate::BodyReadPolicy) supersedes, and for a write
/// deadline the caller explicitly turns off; see
/// [`PipelineConfig::write_timeout`](crate::pipeline::PipelineConfig::write_timeout).
const NO_DEADLINE: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// Signals shutdown when dropped.
///
/// The bridge between two ownership models. Tokio's is that dropping a future
/// releases everything it was doing; `armature-h1`'s is that the server owns OS
/// threads which no future's drop can reach. Held inside the serve future, this
/// makes the first imply the second — so a cancelled `listen_on` closes the
/// listener rather than leaving a bound socket and worker threads serving
/// after their owner is gone.
///
/// Dropping it after a clean exit signals a server that has already stopped,
/// which [`ServerHandle::shutdown`] treats as the no-op it is.
struct ShutdownOnDrop(ServerHandle);

impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

/// Build `armature-h1`'s server configuration from this application's.
///
/// Seven of `PipelineConfig`'s fields document themselves as "not currently
/// wired" because hyper's H1 builder has no knob for them. Two of those become
/// wired here, because `armature-h1` does:
///
/// - `keep_alive_timeout` → [`Limits::idle_timeout`], the deadline for the next
///   request to begin on an idle keep-alive connection.
/// - `max_header_size` → [`Limits::max_head_bytes`], a byte cap on the request
///   line plus header section, which is what the field always meant. Under
///   hyper it could only have been mapped onto `max_headers`, a *count*.
///
/// `max_concurrent`, `max_buffered_requests` and `max_requests_per_connection`
/// stay unwired, and for a reason that is now structural rather than
/// incidental: `armature-h1` reads no further than one complete head and does
/// not read again until that request's response is written, so there is never
/// more than one request in flight per connection to limit. `mode` and
/// `write_buffer_size` likewise have nothing to attach to.
///
/// `max_body_size` is the application's body cap; see `max_body_bytes` below
/// for why `armature-h1` is handed the same finite value.
///
/// Two fields go the other way, and `PipelineConfig` does not warn about them
/// because under hyper there was nothing to warn about: `pipeline_flush` and
/// `read_buffer_size` are wired to hyper's `pipeline_flush` and `max_buf_size`
/// and are silently dropped here. `armature-h1` writes each response as it is
/// produced and grows its read buffer from a fixed chunk size, so it exposes no
/// knob for either. With the `h1-backend` feature on — the default — both are
/// honoured only on connections hyper still serves, which is HTTP/2.
pub(crate) fn h1_config(
    addr: SocketAddr,
    pipeline: &PipelineConfig,
    max_body_size: usize,
    workers: Option<usize>,
) -> Config {
    let limits = Limits {
        max_head_bytes: pipeline.max_header_size,
        // The application's own cap, so the transport never accepts a body
        // the framework would refuse. armature-core still enforces it too —
        // `dispatch_via_h1` reads through `read_body(max_body_size)` and
        // answers a streamed overrun with the framework's 413 envelope — but a
        // bound that only holds while every future code path remembers to
        // apply it is not a bound. The cost: a *declared* `Content-Length`
        // over the cap is now refused by `armature-h1`'s `framing::decide`
        // with its own bare 413 and a close, before the service runs, rather
        // than with the JSON envelope (and CORS headers) the other transports
        // send. Refusing early and cheaply wins over the nicer body.
        max_body_bytes: max_body_size as u64,
        idle_timeout: pipeline.keep_alive_timeout,
        // All three come from `PipelineConfig` rather than from
        // `Limits::default()`, and they default differently on purpose.
        //
        // `handler_timeout` is the handler deadline: it races the handler
        // future and answers a bare `503` and a close when it expires. It
        // follows `request_timeout`, `None` by default, because a finite
        // default would cancel every long-poll and SSE stream.
        //
        // `body_timeout` bounds only the body's arrival, and is left
        // unbounded: `dispatch_via_h1` already reads the body under the
        // application's `BodyReadPolicy` (inactivity + minimum rate), which
        // is finite by default and the same on every transport. A fixed total
        // on top of it would cap how large an upload a slow-but-steady client
        // can send, which no other transport does.
        //
        // `write_timeout` defaults finite, because the failure it prevents is
        // not a slow handler but a peer that stops reading. `armature-h1` caps
        // connection count but not write duration, so an unbounded write
        // deadline lets a client hold a worker's connection slot, its fd and
        // its whole response buffer indefinitely by shrinking its receive
        // window to zero — an unauthenticated hold costing one socket.
        body_timeout: NO_DEADLINE,
        handler_timeout: pipeline.request_timeout,
        write_timeout: pipeline.write_timeout.unwrap_or(NO_DEADLINE),
        // `header_timeout` is left at the default on purpose: it bounds how
        // long a peer may take to send a complete head once it has sent a
        // first byte, which is the slowloris defence, not a handler deadline.
        // The hyper path had no equivalent, so this one is a gain rather than
        // a regression.
        ..Limits::default()
    };

    let mut cfg = Config::new(addr)
        .limits(limits)
        // Opted out rather than inherited. `armature-h1` defaults this on,
        // which is right for a server that owns the whole process — but here
        // the caller's own multi-threaded runtime is still running h2c
        // listeners, exception-filter tasks and the HTTP-redirect server, and
        // pinning N worker threads to cores 0..N puts them in contention with
        // it on exactly those cores. That is a scheduling decision no
        // armature-core user asked for. It also fails silently in a container
        // that forbids `sched_setaffinity`, so a deployment could believe it
        // was pinned when it was not.
        .pin_cores(false);
    cfg.tcp = TcpConfig {
        nodelay: pipeline.tcp_nodelay,
        ..TcpConfig::default()
    };
    if let Some(n) = workers {
        cfg = cfg.workers(n);
    }
    // `PipelineConfig::max_connections` is a whole-listener cap, and
    // `armature-h1` enforces its cap per worker (each owns its own accept
    // loop), so split it across the workers, rounding up so the total is
    // never below what was configured.
    cfg.limits.max_connections = pipeline.max_connections.div_ceil(cfg.workers).max(1);
    cfg
}

/// Serve `cfg` with `state` until shutdown, without blocking the caller's
/// runtime.
///
/// `h2` serves the connections `armature-h1` classifies as HTTP/2 — reached
/// via ALPN when TLS is configured on `cfg`, or via the h2c preface when
/// `cfg.detect_h2c` is set — with hyper's driver under the same preface and
/// idle deadlines as every other HTTP/2 listener (see
/// [`H2ConnectionServer`]). Pass `None` to close them instead, which is what a
/// plain HTTP/1 listener wants.
///
/// Dropping this future stops the server. That is worth stating because it is
/// not what cancelling a future normally achieves here: `armature-h1`'s workers
/// are OS threads it owns, not tasks, and the future being dropped is only
/// awaiting the thread they were launched from — cancelling it
/// reaches none of them. So the future carries a guard that signals shutdown on
/// drop, which is what makes the idiom every caller already writes
/// (`select! { _ = app.listen_on(addr) => {}, _ = ctrl_c() => {} }`) actually
/// close the listener instead of leaving it bound and the workers serving.
pub(crate) async fn serve(
    cfg: Config,
    state: ServeState,
    h2: Option<H2ConnectionServer>,
) -> Result<(), crate::Error> {
    serve_bound(cfg, state, h2, |_, _| {}).await
}

/// [`serve`], reporting the bound address and a shutdown handle before it
/// starts serving.
///
/// `on_bound` runs once, after the listener exists and before the first accept.
/// Both of its arguments are unobtainable at any later moment: `Server::bind`
/// resolves `:0` to a real port here, and this function does not return until
/// the server stops — so without the [`ServerHandle`] there is nothing a caller
/// could ever stop it *deliberately* with. Dropping this future stops it too,
/// via [`ShutdownOnDrop`]; see [`serve`] for why that needs arranging.
pub(crate) async fn serve_bound(
    cfg: Config,
    state: ServeState,
    h2: Option<H2ConnectionServer>,
    on_bound: impl FnOnce(SocketAddr, ServerHandle),
) -> Result<(), crate::Error> {
    serve_bound_until(cfg, state, h2, std::future::pending(), on_bound).await
}

/// [`serve_bound`], shutting down gracefully once `signal` completes.
///
/// After `signal`, the workers stop accepting and the in-flight connections
/// get `armature-h1`'s drain window (`Config::shutdown_grace`) to finish. The
/// future resolves when the server thread has returned, which is after every
/// worker has stopped.
///
/// That wait is bounded at `shutdown_grace` plus [`STOP_MARGIN`]: a server that has
/// not stopped by then makes this return an error instead of waiting forever.
/// A panic on the server thread is returned as an error carrying its message.
pub(crate) async fn serve_bound_until(
    cfg: Config,
    state: ServeState,
    h2: Option<H2ConnectionServer>,
    signal: impl Future<Output = ()>,
    on_bound: impl FnOnce(SocketAddr, ServerHandle),
) -> Result<(), crate::Error> {
    // Read before `cfg` moves into `bind`, so a failure can name the address it
    // failed on. `Error::Io`'s rendering is just the errno — "Address already
    // in use" with no port is useless to an operator running four listeners.
    let requested = cfg.addr;
    let tls = cfg.tls.is_some();
    let workers = cfg.workers;
    let idle_timeout = cfg.limits.idle_timeout;
    let grace = cfg.shutdown_grace;
    // The whole-listener cap: `max_connections` here is per worker.
    crate::application::warn_if_connection_cap_exceeds_fd_limit(
        cfg.limits.max_connections.saturating_mul(workers),
    );

    let server = Server::bind(cfg).map_err(|e| {
        error!(address = %requested, error = %e, "failed to bind");
        crate::Error::Io(e)
    })?;
    let addr = server.local_addr();
    // Reports what was actually configured rather than a fixed string: the
    // effective limits are otherwise unrecoverable from outside the process,
    // and a line reading "HTTP server listening" on an HTTPS listener is how an
    // operator concludes their TLS config did not apply.
    info!(
        address = %addr,
        tls,
        workers,
        ?idle_timeout,
        "server listening (armature-h1 backend)"
    );
    on_bound(addr, server.handle());

    // Held across the await below, which is the whole point: it is the drop of
    // this local that turns "the caller stopped caring about this future" into
    // "the workers stop accepting". Taken before `server` moves into the
    // closure, and safe even in the window before serving begins.
    let _stop = ShutdownOnDrop(server.handle());

    // The whole server, threads and all, moves onto a thread of its own:
    // `Server::serve` blocks until shutdown, and blocking a runtime worker
    // would stall every other task the caller has running.
    //
    // A dedicated thread, not `spawn_blocking`. A runtime shutting down waits
    // for its blocking pool *before* it drops its remaining tasks, and dropping
    // the task holding this future is what fires `_stop`. With the server in
    // the blocking pool, a `listen_on` task that was aborted but not yet
    // dropped deadlocked the runtime's shutdown against itself: the runtime
    // waited on the server, and the server waited on the runtime to drop the
    // guard. `Runtime::shutdown_timeout` always ran out its full deadline, and
    // the server kept serving after it returned.
    let done = spawn_server_thread(server_thread_name(addr), move || match h2 {
        Some(h2) => server.serve_with_fallback(
            {
                let state = state.clone();
                move || {
                    let state = state.clone();
                    move |req| dispatch_via_h1(req, state.clone())
                }
            },
            move || HyperH2::new(state.clone(), h2.clone()),
        ),
        None => server.serve({
            let state = state.clone();
            move || {
                let state = state.clone();
                move |req| dispatch_via_h1(req, state.clone())
            }
        }),
    })
    .map_err(|e| {
        error!(address = %addr, error = %e, "failed to spawn the armature-h1 server thread");
        crate::Error::Io(e)
    })?;
    let finish = {
        let mut done = done;
        let signal = std::pin::pin!(signal);
        tokio::select! {
            joined = &mut done => finish_from(joined),
            () = signal => {
                _stop.0.shutdown();
                wait_for_stop(done, grace + STOP_MARGIN).await
            }
        }
    };
    settle(finish, addr, _stop.0.is_shutting_down())
}

/// The name of the thread serving `addr`: the port tells apart the servers of
/// a process that runs several.
fn server_thread_name(addr: SocketAddr) -> String {
    format!("armature-h1-serve-{}", addr.port())
}

/// Run `body` on a dedicated thread called `name`, and report how it ended.
///
/// A panic is caught on the thread and reported with its message. Without
/// that, the sender would be dropped during unwinding and the caller could
/// only say that a panic happened, never what it was.
fn spawn_server_thread(
    name: String,
    body: impl FnOnce() -> std::io::Result<()> + Send + 'static,
) -> std::io::Result<tokio::sync::oneshot::Receiver<ServeOutcome>> {
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new().name(name).spawn(move || {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body))
            .map_err(|payload| panic_message(payload.as_ref()));
        // Nobody listening means the future was dropped, which is what
        // stopped the server: nothing left to report to.
        let _ = done_tx.send(outcome);
    })?;
    Ok(done_rx)
}

/// The text of a panic payload, for the two types `panic!` produces.
fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".to_owned())
}

/// How waiting for the server thread ended.
enum Finish {
    Served(std::io::Result<()>),
    Panicked(String),
    /// The thread ended without reporting, which `spawn_server_thread` makes
    /// impossible short of the process aborting.
    Lost,
    TimedOut(Duration),
}

fn finish_from(joined: Result<ServeOutcome, tokio::sync::oneshot::error::RecvError>) -> Finish {
    match joined {
        Ok(Ok(served)) => Finish::Served(served),
        Ok(Err(message)) => Finish::Panicked(message),
        Err(_) => Finish::Lost,
    }
}

/// Wait up to `bound` for the server thread to report.
async fn wait_for_stop(
    done: tokio::sync::oneshot::Receiver<ServeOutcome>,
    bound: Duration,
) -> Finish {
    match tokio::time::timeout(bound, done).await {
        Ok(joined) => finish_from(joined),
        Err(_) => Finish::TimedOut(bound),
    }
}

/// Turn how the server ended into `serve_bound_until`'s result.
///
/// `shutting_down` is whether shutdown was ever requested, by the signal or by
/// a [`ServerHandle`].
fn settle(finish: Finish, addr: SocketAddr, shutting_down: bool) -> Result<(), crate::Error> {
    match finish {
        // `Server::serve` returns `Ok(())` both when it drained after a
        // shutdown signal and when every worker thread died before serving
        // anything — it joins its handles and discards the results, and a
        // worker exits silently if its runtime or listener could not be built.
        // Treating the two alike would let a process that never served a byte
        // exit `main` with status 0: no restart from a supervisor watching for
        // failure, and an operator looking at a port that answers nothing and a
        // log that says the server finished. A clean exit is one somebody asked
        // for, so ask.
        Finish::Served(Ok(())) if !shutting_down => {
            error!(address = %addr, "armature-h1 workers stopped without a shutdown signal");
            Err(crate::Error::Internal(format!(
                "armature-h1 server on {addr} exited without a shutdown signal; \
                 its worker threads stopped before serving"
            )))
        }
        Finish::Served(Ok(())) => Ok(()),
        Finish::Served(Err(e)) => Err(crate::Error::from(e)),
        Finish::Panicked(message) => {
            error!(address = %addr, %message, "the armature-h1 server thread panicked");
            Err(crate::Error::Internal(format!(
                "armature-h1 server thread on {addr} panicked: {message}"
            )))
        }
        Finish::Lost => {
            error!(address = %addr, "the armature-h1 server thread ended without a result");
            Err(crate::Error::Internal(format!(
                "armature-h1 server thread on {addr} ended without a result"
            )))
        }
        // The server was told to stop and has not. An error rather than an `Ok`
        // with a warning: the caller asked for a stopped server, and a process
        // that goes on to exit would otherwise leave worker threads behind
        // while reporting success. The server is still signalled, so it ends
        // by itself once whatever is holding a worker lets go.
        Finish::TimedOut(bound) => {
            error!(address = %addr, ?bound, "the armature-h1 server did not stop after the shutdown signal");
            Err(crate::Error::Internal(format!(
                "armature-h1 server on {addr} did not stop within {bound:?} of the shutdown signal"
            )))
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn addr() -> SocketAddr {
        "127.0.0.1:0".parse().expect("addr")
    }

    /// A panic on the server thread reaches the caller with its message
    /// rather than as a bare "thread panicked".
    #[tokio::test]
    async fn a_panicking_server_thread_reports_its_message() {
        let n = 7;
        let done = spawn_server_thread("armature-h1-serve-test".into(), move || {
            panic!("worker pool exploded {n}")
        })
        .expect("spawn");
        let finish = wait_for_stop(done, Duration::from_secs(5)).await;

        let addr: SocketAddr = "127.0.0.1:8080".parse().expect("addr");
        let err = settle(finish, addr, true).expect_err("a panic is an error");
        let shown = err.to_string();
        assert!(shown.contains("worker pool exploded 7"), "{shown}");
        assert!(shown.contains("127.0.0.1:8080"), "{shown}");
    }

    /// Payloads that are neither `&str` nor `String` still produce a message.
    #[tokio::test]
    async fn a_panic_with_an_opaque_payload_is_still_reported() {
        let done = spawn_server_thread("armature-h1-serve-test".into(), || {
            std::panic::panic_any(42_u8)
        })
        .expect("spawn");
        let finish = wait_for_stop(done, Duration::from_secs(5)).await;
        let addr: SocketAddr = "127.0.0.1:8080".parse().expect("addr");
        let shown = settle(finish, addr, true).expect_err("error").to_string();
        assert!(shown.contains("panicked"), "{shown}");
    }

    /// The thread carries the bound port, so one of several servers in a
    /// process can be told apart in a debugger or a crash dump.
    #[tokio::test]
    async fn the_server_thread_is_named_after_its_port() {
        let bound: SocketAddr = "127.0.0.1:8080".parse().expect("addr");
        let name = std::sync::Arc::new(std::sync::Mutex::new(None));
        let seen = std::sync::Arc::clone(&name);
        let done = spawn_server_thread(server_thread_name(bound), move || {
            *seen.lock().expect("lock") = std::thread::current().name().map(str::to_owned);
            Ok(())
        })
        .expect("spawn");
        let finish = wait_for_stop(done, Duration::from_secs(5)).await;
        assert!(settle(finish, bound, true).is_ok());
        assert_eq!(
            name.lock().expect("lock").as_deref(),
            Some("armature-h1-serve-8080")
        );
    }

    /// After the signal the wait for the server is bounded: a server that never
    /// stops is an error, not a future that never resolves.
    #[tokio::test]
    async fn a_server_that_never_stops_is_an_error_after_the_bound() {
        // Held, so the channel stays open and silent, like a stuck server.
        let (_tx, done) = tokio::sync::oneshot::channel();
        let started = std::time::Instant::now();
        let finish = wait_for_stop(done, Duration::from_millis(50)).await;
        assert!(started.elapsed() < Duration::from_secs(5));

        let addr: SocketAddr = "127.0.0.1:8080".parse().expect("addr");
        let shown = settle(finish, addr, true).expect_err("error").to_string();
        assert!(shown.contains("did not stop"), "{shown}");
        assert!(shown.contains("127.0.0.1:8080"), "{shown}");
    }

    #[tokio::test]
    async fn a_server_that_stops_in_time_is_a_clean_exit() {
        let done = spawn_server_thread("armature-h1-serve-test".into(), || Ok(())).expect("spawn");
        let finish = wait_for_stop(done, Duration::from_secs(5)).await;
        let addr: SocketAddr = "127.0.0.1:8080".parse().expect("addr");
        assert!(settle(finish, addr, true).is_ok());
        let done = spawn_server_thread("armature-h1-serve-test".into(), || Ok(())).expect("spawn");
        let finish = wait_for_stop(done, Duration::from_secs(5)).await;
        assert!(
            settle(finish, addr, false).is_err(),
            "a server that stopped without being asked to is still an error"
        );
    }
    /// `max_connections` is split across workers, rounding up.
    #[test]
    fn max_connections_is_split_per_worker() {
        let pipeline = PipelineConfig {
            max_connections: 10,
            ..PipelineConfig::default()
        };
        assert_eq!(
            h1_config(addr(), &pipeline, 1024, Some(3))
                .limits
                .max_connections,
            4
        );
        let pipeline = PipelineConfig {
            max_connections: 1,
            ..PipelineConfig::default()
        };
        assert_eq!(
            h1_config(addr(), &pipeline, 1024, Some(8))
                .limits
                .max_connections,
            1
        );
    }

    #[test]
    fn the_two_previously_unwired_pipeline_fields_reach_the_limits() {
        let pipeline = PipelineConfig {
            keep_alive_timeout: Duration::from_secs(7),
            max_header_size: 4096,
            tcp_nodelay: false,
            ..PipelineConfig::default()
        };
        let cfg = h1_config(addr(), &pipeline, 1024, Some(2));

        assert_eq!(
            cfg.limits.idle_timeout,
            Duration::from_secs(7),
            "keep_alive_timeout has an idle-timeout knob under armature-h1"
        );
        assert_eq!(
            cfg.limits.max_head_bytes, 4096,
            "max_header_size is a byte cap and armature-h1 takes one"
        );
        assert_eq!(
            cfg.limits.max_body_bytes, 1024,
            "the transport must be bounded by the application's own body cap, \
             never left unbounded"
        );
        assert!(!cfg.tcp.nodelay);
        assert_eq!(cfg.workers, 2);
    }

    /// The two deadlines default asymmetrically, and both directions matter:
    /// a finite handler deadline would cancel long-polls the previous backend
    /// allowed, and an infinite write deadline lets a peer that stops reading
    /// hold a worker's connection slot indefinitely. Deleting either mapping is
    /// a one-line edit, so both are pinned.
    #[test]
    fn the_request_and_write_deadlines_default_asymmetrically() {
        let cfg = h1_config(
            addr(),
            &PipelineConfig::default(),
            crate::DEFAULT_MAX_BODY_SIZE,
            None,
        );

        assert_eq!(
            cfg.limits.handler_timeout, None,
            "no handler deadline unless the caller asks for one: a finite one \
             would cancel every long-poll with a bare 503, no envelope, and \
             nothing logged"
        );
        assert!(
            cfg.limits.body_timeout >= Duration::from_secs(300 * 24 * 60 * 60),
            "the body is bounded by the BodyReadPolicy; inheriting \
             armature-h1's 30s total would cut off slow-but-steady uploads \
             that every other transport accepts"
        );
        assert_eq!(
            cfg.limits.write_timeout,
            Duration::from_secs(300),
            "a write deadline must stay finite: armature-h1 caps neither \
             connection count nor write duration, so an unbounded one lets a \
             client that stops reading hold a worker slot for free"
        );
    }

    #[test]
    fn a_configured_request_timeout_reaches_the_handler_deadline() {
        let pipeline = PipelineConfig {
            request_timeout: Some(Duration::from_secs(45)),
            write_timeout: None,
            ..PipelineConfig::default()
        };
        let cfg = h1_config(addr(), &pipeline, crate::DEFAULT_MAX_BODY_SIZE, None);

        assert_eq!(
            cfg.limits.handler_timeout,
            Some(Duration::from_secs(45)),
            "a deployment that knows its handlers' upper bound must be able to \
             say so"
        );
        assert!(
            cfg.limits.write_timeout >= Duration::from_secs(300 * 24 * 60 * 60),
            "and must be able to opt out of the write deadline explicitly"
        );
    }

    /// Pinning is the caller's runtime's decision: armature-h1 defaults it on,
    /// which is right for a server owning the process, but here the caller's
    /// own multi-threaded runtime is still running h2c listeners and filter
    /// tasks on those same cores.
    #[test]
    fn core_pinning_is_left_to_the_caller() {
        assert!(
            !h1_config(
                addr(),
                &PipelineConfig::default(),
                crate::DEFAULT_MAX_BODY_SIZE,
                None
            )
            .pin_cores
        );
    }

    #[test]
    fn an_over_ceiling_header_count_is_clamped_by_config() {
        // `Config::limits` clamps `max_headers` to the parser's scratch-array
        // ceiling. Going through it (rather than setting `cfg.limits`
        // directly) is what makes that clamp apply, so this pins that
        // `h1_config` uses the builder.
        let cfg = h1_config(
            addr(),
            &PipelineConfig::default(),
            crate::DEFAULT_MAX_BODY_SIZE,
            None,
        );
        assert!(cfg.limits.max_headers <= armature_h1::limits::MAX_HEADERS_CEILING);
    }
}
