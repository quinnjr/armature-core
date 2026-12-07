# Changelog — `armature-core`

All notable changes to this crate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this crate adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Changes at or before `0.6.0` are recorded in the workspace
[`CHANGELOG.md`](../CHANGELOG.md).

## [Unreleased]

## [0.14.1] - 2026-12-07

### Changed

- Requires `armature-h1` 0.7.2.

### Added

- `Application::listen_with_shutdown(addr, signal)` and `Application::listen_https_with_shutdown(addr, tls, signal)`: serve like `listen_on` / `listen_https_on` until `signal` completes, then stop accepting. The listener is bound before the signal is looked at, so a bind error is returned even when the signal has already completed. With the `h1-backend` feature, in-flight requests get `armature-h1`'s shutdown grace to finish, idle keep-alive connections are closed at once, and the future resolves once every worker thread has stopped, or with an error if they have not within the grace plus 2 s. On the hyper path (without `h1-backend`) every accepted connection is told to shut down gracefully and the future resolves once they have ended: a request in flight is answered and its connection closed, idle connections and unfinished TLS handshakes are closed at once, and connections still open after the same 10 s grace are aborted and reported as an error. If the timeout error is returned, the server has been told to stop but its threads and port may stay held until it does (process exit reclaims them), so do not rebind the address in the same process.

### Fixed

- `h1-backend`: aborting a task running `listen_on` (or any `listen_https*` / `listen_with_config` listener) no longer stalls the runtime's shutdown. The `armature-h1` server ran on `spawn_blocking`, and a runtime shutting down waits for its blocking pool before it drops its tasks. Dropping the task is what signals the server to stop, so `Runtime::shutdown_timeout` always ran out its full deadline, and the server kept its port and threads after it returned. The server now runs on a dedicated thread named `armature-h1-serve-<port>`, and a panic on it is returned with its message.
- On Windows, stopping a multi-worker `armature-h1` server (by signal, abort or drop) can leave a worker blocked in `accept()` and the port held. This needs `armature-h1` 0.7.2, which also closes idle keep-alive connections at shutdown instead of waiting out the grace for them; with 0.7.1, `listen_with_shutdown` returns an error after the grace plus 2 s.

## [0.14.0] - 2026-12-04

### Changed

- Requires `armature-h1` 0.7.
- TLS now uses rustls's `aws-lc-rs` crypto provider instead of `ring` (rustls 0.23.48 deprecated `ring`: no post-quantum key exchange). This covers `TlsConfig`, the HTTPS listeners, HTTP/3 (`quinn` with `rustls-aws-lc-rs`) and `self-signed-certs` (`rcgen` with `aws_lc_rs`). Building now compiles `aws-lc-sys` (needs a C compiler). `deny.toml` no longer bans `aws-lc-*`.
- Raised the MSRV to Rust 1.100 (`rust-version = "1.100"`); the CI MSRV job now checks on 1.100.0.

## [0.13.0] - 2026-10-31

### Security

- **`ModuleRegistry` binds module guards to the module's routes.** `ModuleRegistry::register_module` registered controller routes with no guards attached and only logged a guard factory failure; it now layers each module's guards onto that module's routes exactly as `Application::register_module` does, and a guard that cannot be built aborts registration. `ModuleRegistry::guards()` is deprecated.
- **HTTP/2 connections are time-bounded.** h2c, HTTPS+h2 and the armature-h1 ALPN fallback close a connection with no request within 10 s, and with GOAWAY after `keep_alive_timeout` with no stream in flight; a silent or PING-only peer previously held a connection slot forever. Every hyper-served socket enforces `PipelineConfig::write_timeout`.
- **Per-connection body budget.** HTTP/2 and HTTP/3 streams draw buffered request bodies from one per-connection budget (default twice the body cap, `Http2Config::max_buffered_body_bytes`); a stream that would exceed it is answered `503`, ending the `max_concurrent_streams` × body-cap amplification.
- **HTTP/3.** The listener negotiates `h3` over ALPN (handshakes previously failed); 0-RTT is off in every preset, and when enabled unconfirmed early requests are limited to safe methods (`425` otherwise) and marked `Early-Data: 1`; QUIC connections are capped at `max_connections`; server keep-alive is off and idle connections are closed; request header sections are capped at 16 KiB (`Http3Config::max_field_section_size`).
- **`:authority` and `Host` must agree.** HTTP/2, HTTP/3 and `micro` answer `400` when they differ and fill `Host` in from `:authority` when it is missing. Hyper HTTP/1.1 paths refuse absolute-form targets, as armature-h1 does.
- **Response cache.** `Vary` is read case-insensitively across every header line, `Vary: *` is never stored, responses to `Authorization` requests are stored only when `public` or `s-maxage` (no longer on `must-revalidate`, since this cache never revalidates), the key includes the normalized `Host` (new `CacheKey::authority`; a duplicate `Host` bypasses the cache), and `206` is no longer cacheable by default.
- **`CacheInterceptor`** bypasses requests carrying `Authorization` or `Cookie`, refuses `no-cache` responses, keys on `Host`, and is bounded (1024 entries by default, `with_capacity`).
- **SSE field injection.** `ServerSentEvent` strips CR/LF from `id`/`event` (and NUL from `id`) and splits `data` on every line terminator, including a bare CR; `validate()` lets callers reject such input instead.
- **Static assets.** Hidden files and directories (`/.env`, `/.git/…`) are `404` unless `serve_hidden` is set (`.well-known` is always served); files over `max_serve_size` are never read whole — `serve_streaming()` streams them and `serve()` refuses them; on-the-fly compression runs off the runtime, capped at 1 MiB and 4 at a time; the content cache is also bounded by bytes (`cache_max_bytes`); text types carry `charset=utf-8`, every file carries `X-Content-Type-Options: nosniff`, SVG carries a restrictive CSP, and ETags are SHA-256 based.
- **Multipart.** RFC 2046 delimiter matching (line start only), quote-aware parameters, duplicate parameters/headers rejected, case-insensitive header names, a 1–70 character boundary, and part-count / header-size limits. `FormFile::safe_filename()` and `save_into()` (contained, never overwrites) are added; `filename` is documented as untrusted and `extension()` is `None` without a dot.
- **Repeated query/form keys resolve to the first value in every API** (`QueryView`, `Query<T>`, `parse_form`, `parse_form_map`, `MultipartParser::to_map`), so a guard and a handler can no longer see different values.
- **Secrets out of logs, `Debug` and error bodies.** Query strings are no longer logged (`zero_cost::LoggingService`, `LoggingInterceptor` — now `tracing` instead of `println!` —, `micro::Logger`, router/handler debug logs) or echoed by exception filters; `HttpRequest`, `QueryParams`, header extractors and `zero_cost` header types redact in `Debug`; the sensitive-header list is extended; deserialization errors from query, path and form extractors no longer expose serde detail to clients or input values to logs.
- **Correlation and request IDs.** Trace, span and correlation IDs come from the OS CSPRNG (previously a time-seeded LCG); inbound IDs are accepted only if they match `[A-Za-z0-9._-]{1,128}` and `traceparent` is validated per W3C; `X-Session-ID` is no longer read from clients; a malformed `X-Request-ID` is replaced rather than reflected.
- **`ApiKeyGuard`** ignores empty configured keys, rejects an empty header, and compares SHA-256 digests in constant time so key lengths do not leak.
- **BREACH.** `CompressionMiddleware` and `micro::Compress` skip responses that set cookies or carry `Cache-Control: no-store`/`private` (`skip_when` overrides).
- **Smaller fixes.** NaN/infinite `q` values are invalid in content negotiation; body-limit route prefixes match on segment boundaries; `JsonStreamSender::send_raw` rejects interior line breaks; ETag parsing follows RFC 9110; duplicate route registrations are logged and reported by `OptimizedRouter::duplicate_routes()`, and the static fast path is first-registration-wins; HMR is off by default in release builds; health indicators are time-bounded and have a summary-only mode; WebSocket rooms are reclaimed and can be capped, with idle-timeout and Origin-allowlist helpers; TLS warns on group/other-readable key files and on self-signed certificates.

- **HTTP/3 streams and handshakes are time-bounded.** A request stream must deliver HEADERS within the head deadline and only then counts as in flight; response writes are bounded by `write_timeout`; unvalidated client addresses get a stateless Retry before a connection slot is taken, and the QUIC handshake is time-bounded — so neither silent streams nor spoofed Initials can hold or exhaust the connection cap. Early data stays unconfirmed if the handshake is lost, and `max_early_data_size` follows `enable_0rtt`.
- **HTTP/2 flow-control starvation.** A stream stays in flight until its response body is sent, and a response that makes no progress for `write_timeout` (e.g. a zero flow-control window) closes the connection.
- **`Host` syntax is validated** on the hyper, `micro`, HTTP/2 and HTTP/3 paths (`a@b`, `a/b` → `400`) and required on HTTP/1.1, matching armature-h1. The HTTP→HTTPS redirect listener applies the write deadline, and the body buffer never grows past the body cap.
- **Caches treat every credential as private.** `CacheInterceptor` and `ResponseCache` treat any credential header (`X-Api-Key`, `X-Auth-Token`, session headers, …) or a middleware-set `VerifiedIdentity`/`RequestRoles` like `Authorization`; `ResponseCache` serves credentialed requests only entries stored as `public`/`s-maxage`. Cache keys keep the `Host` port, and `QueryView` decodes exactly like `Query<T>` (empty keys kept, invalid UTF-8 decoded lossily, strict `%XX`), so a cache key can no longer merge requests the handler treats differently. `CacheInterceptor` is also bounded in bytes (1 MiB per body, 64 MiB total).
- **Module guards.** A module that declares guards but no controllers now fails at startup (`Application` and `ModuleRegistry`) instead of leaving them inert, and the docs no longer claim importers inherit a module's guards. A global `DynamicModule` no longer overflows the stack in `ModuleRegistry`. Route-scoped guards and middleware run before route parameter constraints, so `400` vs `401/403` no longer reveals guarded routes.
- **No request input in logs or error bodies.** Request-failure logs use the new `Error::log_display()`, which omits serde text (it quotes request input); `RouteNotFound` answers a fixed `Not Found`; route-constraint messages no longer echo the value; `Debug` of `HttpResponse`, `LazyHeaders`, `FormFields`, `FormField`/`FormFile` and the arena/batch/pooled request types redacts; logged bodies are redacted before truncation; header names containing `session`, `auth` or `-key` are sensitive.
- **BREACH and compression.** `CompressionMiddleware` sees cookies set through the cookie API and directives with arguments (`private="Set-Cookie"`); a cancelled request keeps its static-compression slot until the work finishes, so `max_concurrent` holds.
- **Static files and uploads.** Index files, the SPA fallback and precompressed siblings that resolve to hidden files are not served, and a path escaping the root is `404` (not `403`). Multipart rejects folded or non-token part headers, backslashes in quoted `name`/`filename`, and `name*`/`filename*`; `safe_filename` strips bidi/zero-width characters and `:` and avoids Windows device names. `JsonStreamSender::send_raw` requires exactly one JSON value.
- **Smaller fixes.** `client_address(0)` is canonical for IPv4-mapped peers and `X-Forwarded-For` hops with ports parse; WebSocket close handshakes are time-bounded and `handle_websocket` defaults to a 300 s idle timeout; `SseBroadcaster` gains a client cap; the disk health check no longer blocks the executor, and liveness/readiness have status-only summaries.

- **Accept loops survive accept errors.** A failed `accept()` (`EMFILE`, `ECONNABORTED`, …) no longer ends a listener — including the HTTP→HTTPS redirect server; loops retry, pausing on descriptor or memory exhaustion, and startup warns when `max_connections` exceeds `RLIMIT_NOFILE`.
- **Minimum response rate on HTTP/2 and HTTP/3.** Responses are held to the `BodyReadPolicy` minimum rate (30 s grace, then 1 KiB/s by default), so a peer can no longer pin every stream's buffered response by granting just enough flow-control credit to dodge the write timeout. HTTP/3 request handlers are owned by their connection and cancelled when it closes.
- **`:authority` is validated** against the `Host` grammar when it is copied into a missing `Host`; `batch::ParsedRequest::to_http_request` keeps repeated headers and applies the same `Host`/authority rules as the serve paths.
- **`X-Forwarded-For` lines that are not UTF-8** make the chain malformed (`client_address*` returns `None`) instead of being skipped, which let client-written hops be used (new `HeaderMap::get_all_bytes`).
- **Uploads.** `FormFile::safe_filename` keeps the final extension when shortening an over-long name, and `extension()` reads it from the sanitized name, so the checked and stored extensions always agree (`A…A.html.png` was checked as `png` but stored as `.html`). Multipart rejects part headers with bare CR/LF or control bytes, non-identity `Content-Transfer-Encoding`, and a close delimiter followed by anything but padding; `CONIN$`/`CONOUT$` are reserved names.
- **Request input in logs and stores.** `CorrelatedError` (and so the `ErrorRegistry` and its JSON export) stores the log-safe message; deserialization errors log only a known serde category plus position, and `Error`'s `Debug` redacts them; the production `NotFoundExceptionFilter` no longer echoes the route; `Debug` of raw bodies, cache keys/entries and the fast/vectored/buffered/pipelined response types redacts; body redaction covers authorization, session, PIN, OTP, CVV and one-time-code fields.
- **Caches.** `private="…"` / `no-cache="…"` are honoured, every `Cache-Control` line counts whatever its casing (any forbidding line wins), and gateway identity headers (client certificates, client principals, JWT assertions, OIDC data, forwarded/remote user) make a request credentialed.
- **Smaller fixes.** Distinct invalid-UTF-8 form keys that decode alike are de-duplicated first-wins; `TextStreamSender::send_line` rejects interior line breaks and NDJSON escapes U+2028/U+2029/U+0085; peer-caused connection failures log at `debug`; WebSocket room cleanup no longer drops a connection that rejoined, and `WebSocketMessage`'s `Debug` omits payloads; the `unsafe impl Send/Sync` on the handler wrapper is removed; `Http3Stats::total_zero_rtt_accepted` counts requests actually served from early data.

- **No hidden upload names.** `FormFile::safe_filename` strips leading dots and whitespace together and never lets a cut stem leave `.{ext}`, so `". " + dots + "htaccess"` can no longer be stored as `.htaccess`; `COM0`/`LPT0` are reserved names.
- **HTTP/2 response tails are watched on the wire.** Bytes h2 still buffers after hyper has released a body are tracked per stream from the frames written (HEADERS, DATA, END_STREAM, RST_STREAM in either direction); a stream that stalls or falls below the minimum rate closes the connection, so a one-byte flow-control window can no longer pin response tails. Hyper-served HTTP/1.1 is held to the same minimum response rate, and `Duration::MAX` timeouts no longer overflow.
- **HTTP/3 request framing.** Connection-specific fields, a `TE` other than `trailers`, and a malformed or mismatched `Content-Length` are `400` (RFC 9114 §4.1.2, §4.2); a failed h3 setup no longer leaks its connection count or idle watcher.
- **Body logging redacts structurally.** `LoggingMiddleware` parses JSON and replaces whole values under credential-named keys (dotted/bracketed keys, arrays and objects, embedded JSON), decodes form fields, logs only part names and sizes for multipart, and logs `<N bytes>` for anything else. The error-message regexes catch `key = value`, `user[password]=` and more key names.
- **`CacheInterceptor` stores only explicitly shareable responses** (`Cache-Control: public` or `s-maxage`), since no list of identity headers is complete; more gateway identity headers (Kong, GCP, nginx mTLS, Pomerium, Vouch, Authelia) count as credentials anyway.
- **Cache keys use the raw query.** `ResponseCache` and `CacheInterceptor` key on the undecoded query segments, so requests that decode alike (`%FF`/`%FE`, `+`/`%20`) but differ raw are separate entries.
- **Routers agree on brace syntax.** `{name}` / `{*name}` mean `:name` / `*name` in both `Router` and `OptimizedRouter` (previously the two could pick different handlers and guards, and a later static route overrode an earlier brace-parameter route); a cached catch-all captures what an uncached match does.
- **Smaller fixes.** `X-XSS-Protection` defaults to `0`; `HeaderMap::host_strict()` added and `host()` documented as raw client text; `Debug` of `QueryView`, raw bodies, write-coalescing buffers, stream chunks and SSE events prints lengths only; client-triggerable rejections log at `debug`; the HMR accept loop backs off on descriptor exhaustion and caps message sizes; `batch` requests keep non-UTF-8 field lines and canonicalize their path.

- **Batch framing.** `BatchParser` refuses a `Content-Length` it cannot read exactly — a sign, junk, a list or repeated lines that disagree, an out-of-range value — instead of treating it as "no body" (a request-desync primitive behind a proxy), and checks `header_len + length` for overflow instead of slicing backwards.
- **Asterisk-form** (`*`) is `400` for any method other than OPTIONS on every serve path, `micro` and `batch` (RFC 9112 §3.2.4); hyper and HTTP/2 passed `GET *` through to parameter and catch-all routes.
- **HTTP/2 wire watch.** A stream the client resets before its response headers reach the socket is no longer counted as open and stalled (which could GOAWAY a healthy connection); the bookkeeping is bounded and exceeding it closes the connection. Deadline arithmetic saturates far in the future, sweeping finished responses is amortized, and the write minimum-rate backlog ends when a flush completes.
- **Body-log redaction fails closed.** A urlencoded or multipart body with an implausible field name (a mislabeled JSON or multipart body) is withheld; credential-key detection splits camelCase and acronyms and treats any symbol as a separator (`newPin`, `smsOtp`, `user/pin`); double-stringified JSON is decoded and a string still holding a quoted credential key is withheld; JSON numbers get the card/SSN value patterns; redaction work per body is bounded.
- **Routing and caches.** Route segments whose name holds pattern syntax (`:*x`, `*{a}`) are literal text in every reading (`**` and `{**}` stay the unnamed catch-all), so `Router`'s `matchit` index and the segment matchers agree; cache keys order raw query segments by their decoded name, so `a=1&%61=2` and `%61=2&a=1` (which first-wins reads differently) are separate entries.
- **Smaller fixes.** `CorrelationContext`'s `Debug` redacts session/user ids and baggage values, and `CorrelatedError::to_json` omits the session id; `micro` logs client-triggered rejections at `debug`; Dependabot updates the crate and fuzz lockfiles together.

- **`micro` holds slow readers to the minimum response rate**, as every `Application` hyper listener already did; a client draining a few bytes per write timeout could keep a micro connection slot for days.
- **Correlation exports.** `CorrelationContext`'s own serialization skips `session_id` and `user_id` and redacts baggage values, so registry records and `ErrorTree`s exported through serde are redacted too (new `ErrorTree::to_json`); `CorrelatedError::to_json` omits the user id.
- **Card numbers in redaction.** Luhn-valid card numbers of 13–19 digits (Amex, 19-digit, any space/dash grouping) are filtered and Luhn-failing ids left alone; card/account number, PAN, IBAN, passcode and `*_key` names are sensitive keys.
- **Smaller fixes.** `safe_filename` checks reserved device names after truncation (a padded `CON` gets its `_`); `ParsedRequest::content_length` reports the same strict length framing uses; client-caused WebSocket protocol errors log at `debug`; `ResponseCacheConfig::require_explicit_public` (default `false`) stores only `public`/`s-maxage` responses, for apps whose identity travels in headers the cache does not recognise.

- **Card redaction no longer misses cards next to other numbers.** Round 6's Luhn-checked pattern stopped at 19 digits, so a date, phone number or id joined to a grouped card (`2026-10-30 4111 1111 1111 1111`) ended the match inside the card and the card was logged in full. The pattern now takes the whole run of digit groups and every group inside any Luhn-valid 13–19 digit window is redacted; cards glued to a letter, in fullwidth digits, or split by dots, double spaces or non-breaking spaces are caught; digit-bearing text that needs no redaction is returned unchanged (logged JSON numbers stay numbers).
- **`RequestRoles` alone must be non-empty to authenticate.** `AuthenticationGuard` (and `RolesGuard` with no required roles) treated an empty `RequestRoles` as a verified identity, so a layer that attaches roles to every request (none for anonymous callers) let every anonymous request through; `VerifiedIdentity`, or at least one role, is now required.
- **Smaller fixes.** Client-caused 4xx results and global-guard rejections log at `debug` (server errors stay at `warn`); `key` is a sensitive key segment anywhere (`signing_key_pem`, `key_material`).

- **Cache privacy for role-only authentication.** Round 7's stricter `AuthenticationGuard` check had also become the caches' test for a per-user request, so a caller authenticated with an empty `RequestRoles` (no `VerifiedIdentity`) looked anonymous to `ResponseCache`/`CacheInterceptor` and its `max-age` response could be served to others. The caches again treat any `RequestRoles` as per-user; only authentication requires a non-empty one (blank role names no longer count either).
- **Card and SSN redaction.** Cards split by tabs, slashes, underscores, en or fullwidth dashes, U+202F or ideographic spaces, or `" - "` are caught, as is a card glued to its expiry or CVV; SSNs in fullwidth digits are caught. The SSN pattern no longer uses a Unicode word boundary, which made redacting non-ASCII text ~30x slower.
- **`ApiKeyGuard` refuses more than one `X-Api-Key`**, so a proxy that appends its own key cannot have the client's checked instead.
- **401/403 stay visible.** Client-caused rejections log at `debug` per request, plus one `warn` summary of the count at most once a minute.

- **`FilterParams` refuses non-identifier field names.** `from_query` dropped nothing, so `?name;DROP TABLE users--=x` became a field name an app could format into SQL; conditions whose field is not `[A-Za-z0-9_]+` are now dropped (as `SortParams` already did). New `FilterParams::from_query_allowed` filters on an allowlist and `like_escape` escapes LIKE values; values must still be bound as parameters.
- **Key=value redaction takes the whole number.** `card_number: 4907 0742 4950 3781` and `ssn: 123 45 6789` lost only their first group to the key pattern, leaving digits too short for the card and SSN patterns; the key patterns now take the following digit groups too.
- **Guards fail closed on blanks.** A `VerifiedIdentity` with a blank subject is not authentication; `RolesGuard` ignores blank role names on both sides and a guard configured with only blank roles denies everything; an empty `MultiGuard` denies instead of admitting. `GuardContext::get_unique_header` and `Header::unique` refuse repeated credential headers.
- **Error responses carry security headers.** `SecurityHeadersMiddleware` and `CorsMiddleware`, registered globally, add their headers to error responses after the exception filters render them (new `Middleware::decorate_error_response`); errors still reach the filters. `SecurityHeadersMiddleware` sends `Referrer-Policy: strict-origin-when-cross-origin` by default and its header set is configurable and validated.
- **Smaller fixes.** `ValidationError::value` actually sanitizes (credential fields `[FILTERED]`, card/SSN/key=value secrets redacted); `ErrorTransformer::redact_email_addresses(true)` opts into e-mail redaction; `DiskHealthIndicator` runs one `statvfs` probe at a time, so a hung filesystem cannot pile up blocking threads; access-log middlewares (`LoggerMiddleware`, `LoggingMiddleware`, micro `Logger`) log 4xx at `debug`; the 401/403 `warn` summary counts every request once from its final status, micro included.

### Added

- `Middleware::decorate_error_response`, `ErrorResponseContext`, `FilterParams::from_query_allowed`, `pagination::like_escape`, `GuardContext::get_unique_header`, `Header::unique`, `ErrorTransformer::redact_email_addresses`, `SecurityHeadersMiddleware::{with_header, try_with_header, with_referrer_policy, with_content_security_policy, with_cross_origin_opener_policy, without}`.
- `HeaderMap::host_strict`, `HeaderMap::get_all_bytes`, `BodyReadPolicy::rate_budget`, `MAX_PRESERVED_EXTENSION_LEN`, `Error::log_display`, `Http3Server::with_write_timeout`, `SseBroadcaster::with_max_clients`/`try_register`, `CacheInterceptor::with_max_body_bytes`/`with_max_total_bytes`, `HealthService::check_liveness_summary`/`check_readiness_summary`.
- `HttpResponse::redirect_local`, `HttpRequest::client_address_trusted` / `client_address_trusted_by`, and `listen_https_on`, `listen_h2c_on`, `listen_https_h2_on`, `listen_h3_on`, `listen_dual_stack_on`.

### Changed

- **Breaking:** new public fields on `StaticAssetsConfig`, `CompressionConfig`, `CacheKey`, `Http2Config` and `Http3Config` break struct-literal construction; `Http3Server::from_state` takes `max_connections`. `serve()` answers `500` for files above `max_serve_size` — use `serve_streaming()` or raise the limit. Multipart bodies must use CRLF line endings.
- **Breaking:** optional dependencies are no longer features of their own (`rcgen`, `quinn`, `h3`, `h3-quinn`); enable `self-signed-certs` / `http3`. `ResponseCacheConfig` gains a public field.
- **Breaking:** `FormFile::extension()` returns `Option<String>` (it reads the sanitized name); `batch::ParsedRequest::to_http_request` / `OwnedParsedRequest::to_http_request` return `Result`.
- **Behaviour (round 4):** `CacheInterceptor` stores only responses marked `public`/`s-maxage`; `SecurityHeadersMiddleware` sends `X-XSS-Protection: 0`.
- **Behaviour:** `handle_websocket` closes connections idle for 300 s; a layered route's `Route::constraints` is `None` (they are enforced inside its handler); hyper HTTP/1.1 requests without `Host` are `400`.
- Dependencies are server-only and ring-only: hyper drops `full`, tokio-tungstenite drops `connect`, rustls/tokio-rustls/quinn drop their default features (no aws-lc, no platform verifier). `Cargo.lock` is committed and CI builds `--locked`; `cargo deny` runs in CI and weekly (including the fuzz workspace, which now has its own lockfile); zstd is built encode-only (its C decoder features are banned in `deny.toml`, which also denies yanked crates); the unused `armature-log` dependency is removed; CI also builds, lints and tests the hyper HTTP/1.1 transport (`--no-default-features`); Dependabot waits seven days before proposing a release; the crate publishes only to crates.io; the published crate excludes CI config, hooks and the fuzz workspace; cargo-husky is removed (enable the hooks with `git config core.hooksPath .cargo-husky/hooks`).
- `sha2` 0.10 → 0.11 (drops the duplicate `digest`/`generic-array` versions; ETag and cache-key digests are unchanged). CI pins the stable toolchain to 1.99.0 instead of tracking `stable`; the fuzz job stays on nightly.

## [0.12.0] - 2026-10-29

### Changed

- **`armature-h1` 0.6 (breaking).** `HeaderId`, `ByteStr` and `Method` are re-exported from `armature-h1`, so their types change with it. 0.6 carries `armature-h1`'s security sweep. On the default `h1-backend` path, a request target whose `%` does not start a complete percent-encoding (`/a%zz`, `?q=100%`) is now `400` + close, and an empty `Host` beside an absolute-form target with an authority is refused. A handler's response header named through `HeaderId::Other` with a well-known name (`Other("Content-Length")`) is now treated as that header; build runtime names with `header_id::intern`.
- **`armature-h1` 0.5.** `PipelineConfig::request_timeout` now maps to `armature-h1`'s new `Limits::handler_timeout`. In 0.5, `body_timeout` bounds only the body's arrival, so the old mapping would no longer have bounded the handler. A handler still running at the deadline is now answered **`503 Service Unavailable`** (was `408`) and the connection closes. `body_timeout` is left unbounded: the `BodyReadPolicy` (inactivity + minimum rate) remains the slow-body defence, the same as on every other transport.

## [0.11.0] - 2026-10-17

### Security

- **Guards can no longer be bypassed by spelling a path differently (C1).** Every serve path (armature-h1, hyper HTTP/1.1 and HTTP/2, HTTP/3, `micro`) now canonicalizes the request path once, before middleware, guards and routing, and rewrites the target to it (`routing::canonicalize_path`): `//` collapses, percent-encoded unreserved characters decode, and `.`/`..` segments, `%2F`, `%5C`, `%00`, `\` and malformed escapes are refused with `400`. Module guards are now bound to the routes their module's controllers register rather than matched against a raw URL prefix, so `GET //admin/users`, `/%61dmin/users` and controller base paths containing `:params` are all guarded.
- **HTTP/2 no longer panics on every connection (H1).** `Http2Builder::configure_hyper_builder` supplies a `TokioTimer`; previously the keep-alive ping every preset enables made hyper panic ("You must supply a timer"), which under `panic = "abort"` killed the process.
- **HTTP/3 goes through the full pipeline (H2).** QUIC requests now get path canonicalization, global middleware and guards, route-scoped guards, CORS, declared-length checks, the slow-body policy and exception filters, exactly like TCP. Multi-slice DATA chunks are no longer truncated to their first slice, and repeated header fields keep every occurrence.
- **Guards fail closed (H5).** `AuthenticationGuard` requires a verified identity extension (`VerifiedIdentity` or `RequestRoles`) instead of any `Authorization: Bearer …` header; `RolesGuard::new(vec![])` means "any authenticated caller", not "everyone"; a module guard whose factory fails aborts registration; `RouteGroup::guard`/`with_guards`/`middleware` are now enforced on routes registered through the group. `ApiKeyGuard` compares keys in constant time.
- **Slow-client defences on by default (H6, M39).** Request bodies are read under a `BodyReadPolicy` (30 s inactivity, 1 KiB/s minimum rate → `408`) on every transport, independent of handler timeouts; hyper HTTP/1.1 builders (including the HTTP→HTTPS redirect server) get a timer and a 10 s header-read timeout; every hyper TLS accept has a 10 s handshake timeout; hyper accept loops cap concurrent connections (`PipelineConfig::max_connections`, default 10 000); armature-h1 is handed the application's finite body cap instead of `u64::MAX`; a request for an unknown route is answered `404` before its body is read when no global guard or middleware is configured.
- **CORS (H7).** `micro::Cors` never reflects the `null` origin, a `*` entry revokes credentials instead of reflecting any origin with `Allow-Credentials: true`, responses carry `Vary: Origin`, and only `OPTIONS` + `Origin` + `Access-Control-Request-Method` is treated as a preflight. `CorsMiddleware` never sends `Allow-Credentials` with `*` and routes non-preflight `OPTIONS`.
- **Logging (M8).** `LoggerMiddleware`, `LoggingMiddleware` and the middleware chain log the path without its query string, which carries reset codes, OAuth `code`s and API keys.
- **HTTP→HTTPS redirect (L1).** The `Location` host comes from an allowlist (`Application::with_https_redirect_hosts`), never verbatim from `Host`; unknown hosts get `400`; the query string is preserved; IPv6 authorities parse correctly.
- **HMR WebSocket (L3).** Upgrades require the manager's random per-process token and a loopback (or explicitly allowed) `Origin`; the server refuses to start in release builds unless `HmrConfig::allow_in_release(true)`.
- **`RegexConstraint` is anchored (L8):** the pattern must match the whole parameter (`\d+` no longer accepts `1abc`).
- `micro`'s response conversion fails closed with a 500 on an unwritable handler header instead of panicking, and drops framing headers like `Application`'s adapters.
- **Shared response cache no longer leaks per-user responses (H8).** `ResponseCache` only stores responses that state their own freshness (`s-maxage`, `max-age`, `Expires`, or `public`); it refuses requests carrying `Cookie` and responses setting a cookie unless the response is `public`, and never stores `Set-Cookie`. Header checks are case-insensitive. QUERY body cache keys use SHA-256 instead of an unkeyed 64-bit `DefaultHasher`, and the path and Vary values in the rendered key are length-prefixed so a crafted header cannot forge another variant's key. `invalidate_prefix` matches the stored path, not a substring of the key.
- **`ETag::from_bytes` uses SHA-256** (was a 64-bit `DefaultHasher`, whose collisions could let a stale `If-Match` pass).
- **Credentials redacted from `Debug` (H27).** `HeaderMap` and `Header` print `<redacted>` for `authorization`, `proxy-authorization`, `cookie`, `set-cookie` and `x-api-key`; `Cookies` prints names only. `HttpRequest`'s `Debug` inherits this.
- **Error bodies don't echo the request target (M9).** `ErrorTransformer` no longer includes the path by default; when enabled it uses the path without the query. Its production logger logs the path only. The static-file 404 names neither path nor query.
- **Cookie attribute injection (M12).** New typed `Cookie` builder validates names (RFC 9110 token), values (RFC 6265 `cookie-octet`), `Path` and `Domain`, and rejects `SameSite=None` without `Secure`. `HttpResponse::cookie` and `clear_cookie` validate and refuse (log, don't set) invalid input.
- **`io_uring` soundness (M15).** Each `IoUringRuntime` operation carries its own `user_data` and `submit_one` loops until *its* CQE; it never returns while the kernel may still own the caller's buffer (a non-retryable wait failure poisons the ring and aborts). Locks are `parking_lot` (no poisoning panics).
- **Deserialization errors are generic to clients (L2).** `Error::to_client_response` (and `ErrorTransformer` in production mode) replace the serde detail with a fixed message; the detail is logged at `debug`. `Validation` messages are application-authored and still returned.
- **Static assets fail closed (L4).** A request path that cannot be canonicalized is a 404 rather than served from the unchecked joined path; index files, `.gz`/`.br` siblings and the SPA fallback are each canonicalized and must stay inside the root (symlinks out are ignored).
- **Raw response writers validate fields (L6).** `ResponseChunks` drops header names that are not tokens and values (and `Set-Cookie`s) containing CR, LF or NUL; `MultiBufferCoalescer::write_header_line` returns an error for them.
- **Disk health check uses `statvfs` (L10)** instead of spawning `df` through `PATH`.
- **I/O safety (L24).** `socket_batch` and `epoll_tuning::configure_socket` take `BorrowedFd<'_>` instead of `RawFd`.
- **NUMA allocations are whole pages (L25)**, so `mbind`/`MPOL_MF_MOVE` never touches memory outside the allocation.
- `armature-h1` now caps connections per worker; `PipelineConfig::max_connections` is split across its workers.

### Added

- `AuthenticationGuard` implements `Default` (and `Clone`, `Copy`, `Debug`), so the type form `#[guard(AuthenticationGuard)]` / `#[use_guard(AuthenticationGuard)]` compiles.
- `Application::use_middleware` — global middleware, run (NestJS order) before global guards, then route-scoped middleware and guards, then the handler.
- `Application::try_create`, `Application::with_body_read_policy`, `Application::with_https_redirect_hosts`, `BodyReadPolicy`.
- `VerifiedIdentity` — the extension an authentication layer inserts after verifying a credential.
- `Router::layer_routes`, `routing::layer_handler`, `routing::canonicalize_path`, `routing::PathRejection`.
- `RouteGroup::add_route` / `RouteGroup::route` — register routes through a group so its prefix, middleware and guards apply.
- `OptimizedRouter::resolve` / `OptimizedRouter::dispatch` and `ResolvedRoute`.
- `PipelineConfig::max_connections` (+ builder method), `pipeline::DEFAULT_MAX_CONNECTIONS`, `pipeline::HEADER_READ_TIMEOUT`.
- `MiddlewareChain::len` / `is_empty`; `HmrConfig::allowed_origins` / `allow_origin` / `allow_in_release`; `HmrManager::token`.
- `Cookie`, `SameSite`, `CookieError`; `HttpResponse::set_cookie` and `HttpResponse::cookie_raw`.
- `Error::client_message`; `headers::is_sensitive_header`, `headers::SENSITIVE_HEADERS`, `headers::REDACTED`; `simd_parser::is_valid_header_value`.

### Changed

- **Breaking:** `AuthenticationGuard` no longer accepts a bare `Bearer` header and answers `401` without a verified identity. Migration: run an authentication middleware (e.g. `armature_auth::JwtAuthMiddleware`) via `Application::use_middleware` so it inserts `VerifiedIdentity`/`RequestRoles` before guards run.
- **Breaking:** `RolesGuard` no longer checks the `Authorization` header; with an empty role list it requires a verified identity. Migration: as above.
- **Breaking:** `Application::create` panics if a module guard cannot be instantiated (previously the module's routes were served unguarded). Migration: use `Application::try_create` to handle the error.
- **Breaking:** module guards bind to their module's routes instead of URL prefixes; a guard no longer runs for an unrelated route that happens to share a prefix.
- **Breaking:** non-canonical paths (`.`/`..` segments, `%2F`, `%5C`, `%00`, `\`, malformed `%`) are refused with `400`; handlers see the canonical target. Migration: clients must not send dot segments or encoded slashes.
- **Breaking:** `Application::listen_with_config` with an HTTP redirect address fails unless `with_https_redirect_hosts` is set.
- **Breaking:** `HmrManager::start_websocket_server` fails in release builds unless `HmrConfig::allow_in_release(true)`; clients must use the injected script (which carries the token).
- **Breaking:** `RegexConstraint::new` anchors the pattern at both ends.
- **Breaking:** `PipelineConfig` has a new public field, `max_connections`; struct literals need `..PipelineConfig::default()`.
- With the default `h1-backend`, a declared `Content-Length` over the body cap is refused by armature-h1 with its own bare `413` (no JSON envelope/CORS) before the handler runs; streamed overruns still get the envelope.
- `Http3Server::new` builds a standalone serve state (route-scoped guards enforced); `listen_h3`/`listen_dual_stack` share the application's.
- **Breaking:** `ResponseCache::store` no longer stores responses without explicit freshness (the default TTL now applies only to `public` responses). Migration: send `Cache-Control: max-age=…`/`s-maxage=…`/`public`, or call `store_with_ttl`.
- **Breaking:** `CacheKey::body_hash` is `Option<[u8; 32]>` (SHA-256), and rendered cache keys have a new format.
- **Breaking:** `ETag::from_bytes` values change (64 hex chars of SHA-256).
- **Breaking:** `HttpResponse::cookie(name, value)` no longer accepts attributes inside `value`. Migration: use `set_cookie(Cookie::new(..).http_only()...)`, or `cookie_raw` for a trusted pre-formatted value.
- **Breaking:** `ErrorTransformer` path inclusion defaults to off. Migration: `.include_path(true)`.
- **Breaking:** `MultiBufferCoalescer::write_header_line` returns `Result<(), Error>`.
- **Breaking:** `socket_batch::{writev, readv, set_tcp_cork, set_tcp_nodelay, send_more, send_final}`, `BatchWriter`/`SendQueue::flush_to_fd`, `ScatterReader::read_from_fd`, `CorkManager::new` (now `CorkManager<'fd>`), `epoll_tuning::configure_socket` and `ConnectionPipeline::apply_cork` take `BorrowedFd<'_>`. Migration: pass `socket.as_fd()`. The non-unix `configure_socket` stub is removed.
- TLS PEM parsing uses `rustls-pki-types`' `PemObject`; the unmaintained `rustls-pemfile` dependency is dropped (M32). Adds `sha2`.
- `HttpsConfig::with_http_redirect` documents the required `Application::with_https_redirect_hosts`.

### Fixed

- Replaced two `fetch_update` calls (deprecated on current toolchains) with CAS loops in `load_balancer` and `streaming`.

## [0.10.0] - 2026-09-15

### Changed

- **Breaking:** `compact_str` (0.9 → 0.10) and `simd-json` (0.17 → 0.18) are public dependencies — `CompactString` fields and `json::Value` (`simd_json::OwnedValue`) appear in this crate's API — so their upgrade is breaking and the minor moves.
- Dependencies bumped to their latest releases: `simd-json` 0.18,
  `compact_str` 0.10, `brotli` 9, `zstd` 0.14, `tokio-tungstenite` 0.30, and
  minor bumps of `tokio`, `hyper`, `http`, `smallvec`, `flate2`, `uuid` and
  `regex`. No source changes were needed. `compact_str` and `simd-json` are
  public dependencies (`CompactString` fields in `fast_response`,
  `memory_opt` and `route_params`; `json::Value` re-exports
  `simd_json::OwnedValue` under the `simd-json` feature), so consumers naming
  those types must move to `compact_str` 0.10 / `simd-json` 0.18 as well.

### Security

- Require `rustls` 0.23.45 or later, which fixes RUSTSEC-2026-0285 (TLS 1.3 handshake messages accepted across encryption-level boundaries).

## [0.9.0] - 2026-08-05

### Release ordering

This release depends on `armature-h1 >= 0.3.0`, and `armature-h1` re-exports
into this crate's public API (`ByteStr`, `HeaderId`, `Method`, `header_id`,
and the signatures that use them), so it is a **public dependency**: two
incompatible `armature-h1` versions in one graph produce `expected HeaderId,
found HeaderId`. That is why this is `0.9.0` and not another `0.8.x` — moving
a public dependency across a `0.x` minor is a breaking change for consumers.

Publish in this order:

1. `armature-h1 0.3.0` to crates.io.
2. `armature-core 0.9.0`.
3. Every sibling crate that pins `armature-core`, re-pinned to `"0.9"` **and
   minor-bumped** (`armature-auth 0.2.1 → 0.3.0`, `armature-jwt 0.2.2 →
   0.3.0`, and so on for all 36). A re-pin alone cannot ship: each sibling
   already sits on a published release at its current version, and crates.io
   refuses a re-publish at the same version. The bump has to be a *minor*
   rather than a patch because each sibling re-exposes `armature-core` types
   in its own public API (`armature-auth`'s guards, `armature-testing`'s
   assertions, …), which makes `armature-core` a public dependency of each of
   them by the same argument that forced this crate to `0.9.0` — so moving
   the requirement across a `0.x` boundary is breaking for their consumers
   too. A sibling still requiring `"0.8"` would resolve a second,
   incompatible `armature-core` alongside this one. Where siblings depend on
   each other (`armature-auth` → `armature-jwt`, `armature-audit` →
   `armature-auth`, `armature-cli` → `armature-app`, `armature-siem` →
   `armature-audit`, and the `armature-proc-macro`/`armature-rhai`
   dependents), publish the depended-on crate first and make sure the
   dependent's requirement names the new minor.
4. `armature-framework 0.6.0` last. Its `src/lib.rs` opens with
   `pub use armature_core::*;`, a glob re-export, so `armature-core` is a
   public dependency of the facade for exactly the reason it is one of this
   crate — and `0.8 → 0.9` is therefore breaking for facade consumers, which
   is why its minor moves rather than its patch. It goes last because it
   depends on the siblings above and its requirements name their new minors.

### Added

- `h1-backend` cargo feature, **on by default**: HTTP/1.1 is served by
  `armature-h1` rather than `hyper::server::conn::http1`. HTTP/2 is still
  hyper's, reached through `armature-h1`'s `H2Fallback` hook when a connection
  negotiates ALPN `h2` — but see the HTTP/2 entries below, because it is not
  wholly unchanged. HTTP/3 is untouched. Turn the feature off
  (`default-features = false`) to keep the previous hyper HTTP/1.1 path.
  Note that Cargo unifies features across a whole dependency graph, so
  `default-features = false` is only reliable if *nothing* else in the build
  enables this crate's defaults.
- `HeaderMap::insert_id` and `HeaderMap::append_id`: insert or append a header
  whose name is already interned. `append_id` is the serve path's entry point
  and is what makes it zero-copy — `armature-h1` parses names straight into
  `HeaderId` and values into `Bytes` slices of the connection's read buffer, so
  a head crosses into `HttpRequest` as a sequence of moves rather than a copy
  per value and a re-intern per name.
- `HeaderMap::get_unique(name) -> Result<Option<&Bytes>, DuplicateField>`, and
  the `DuplicateField` error it returns. The serve path now keeps every
  occurrence of a repeated field, and every other accessor except `get_all`
  answers with the *first* — which for a single-valued field is the hazard this
  closes. A fronting proxy that appends rather than replaces (Envoy's
  `APPEND_IF_EXISTS_OR_ADD`, nginx `add_header`) leaves the client's line first
  and its own second, so a client sending `X-Authenticated-User: admin` outranks
  the proxy's `alice` under `get`. `get_unique` answers only when exactly one
  occurrence exists and reports the count otherwise, so a caller can reject a
  request that says two contradictory things rather than guess.

- `PipelineConfig::request_timeout` and `PipelineConfig::write_timeout`, both
  wired on the `h1-backend` path to `armature-h1`'s `Limits::body_timeout` and
  `Limits::write_timeout`. They default asymmetrically, deliberately.

  `request_timeout` defaults to `None`. Its underlying deadline races the
  *entire handler future*, not just the body read, so a finite default would
  make the backend swap silently cancel every long-poll, SSE stream and slow
  upload the hyper path allowed — with a bare `408`, no error envelope, and
  nothing logged, because the handler is cancelled before it can return. A
  deployment that knows its handlers' upper bound sets it; note that it is also
  the only bound on a peer that sends a complete head and then trickles its
  body, so a server exposed directly to the internet should.

  `write_timeout` defaults to five minutes. The failure it prevents is not a
  slow handler but a peer that stops reading: `armature-h1` caps neither
  connection count nor write duration, so an unbounded write deadline lets a
  client hold a worker's connection slot, its file descriptor and its whole
  response buffer indefinitely by shrinking its receive window to zero.

### Changed

- **Breaking (behaviour, not signature)**: with default features, HTTP/1.1
  parsing is `armature-h1`'s and is stricter than hyper's. A bare LF as a line
  terminator, a `#` fragment in the request target, and an unsupported transfer
  coding are refused rather than accepted or silently repaired, and every
  framing rejection closes the connection. That strictness is the reason for
  the swap — leniency that differs from a peer's leniency is the request
  smuggling vector — but a client that relied on hyper's permissiveness will
  now be refused. See `armature-h1`'s `BACKENDS.md`.
- `PipelineConfig::keep_alive_timeout` and `PipelineConfig::max_header_size`
  are now wired on the `h1-backend` path, to `Limits::idle_timeout` and
  `Limits::max_head_bytes`. Both documented themselves as unwired because
  hyper's H1 builder had no knob for them; `armature-h1` does. Configurations
  that set them and saw no effect will now see one.
- `Application::listen_on`, `listen_https`, `listen_https_h2`,
  `listen_with_config` and `listen_dual_stack` keep their signatures. Serving
  moves onto `armature-h1`'s thread-per-core worker threads, run from a
  blocking-pool thread so the caller's runtime is not blocked.
- **A handler must not block on the `h1-backend` path.** One thread serves
  every connection on its core, so a blocking handler stalls all of them. The
  hyper path's work-stealing runtime hid this; this one does not. Move
  genuinely blocking work to a shared pool.
- Repeated header fields are preserved rather than collapsed. The hyper path
  stored headers with `HeaderMap::insert`, which replaces, so a field the wire
  sent twice survived only as its last occurrence; the serve path now appends,
  and a single-valued lookup returns the first. See the `client_address` entry
  under **Fixed** for why this mattered.
- **Breaking (behaviour, not signature)**: `HeaderMap::insert`, `insert_id` and
  `remove` now act on *every* occurrence of a repeated field, matching
  `http::HeaderMap::insert`. Each previously touched only the first, which
  became a security hole the moment the serve path started appending: the
  canonical sanitisation idiom
  `headers.insert("X-Forwarded-For", trusted_value)` left the client's second
  field line in the map, where `client_address` went on reading it as a hop.
  `insert`/`insert_id` still return the value the first occurrence held;
  `remove` still returns the first value, and `remove_all` still returns the
  count.
- **Breaking (behaviour, not signature)**: `HeaderMap::authorization`,
  `content_length` and `host` fail closed on a duplicated field, returning
  `None` where they previously returned the first occurrence. All three are
  single-valued by their RFCs, and since the serve path keeps both lines,
  "first wins" would systematically prefer the client's line over an appending
  proxy's. Two `Content-Length` lines are the request-smuggling shape RFC 9112
  §6.3 requires be rejected, and two `Host` lines leave no single authority to
  route or cache under. `get`, `get_bytes` and `get_all` are unchanged.
- The per-request `trace!("Incoming request")` record now comes from the shared
  dispatch path, so both backends emit it. It was previously written only by
  the hyper adapter, which would have left HTTP/1.1 with no arrival record at
  all — and none whatsoever for a request rejected at CORS preflight or the
  body limit, which are decided before routing.
- On the `h1-backend` path, `PipelineStats` and `Http2Stats` connection and
  request counters stay at zero: `armature-h1` owns the accept loop and exposes
  no hook to count from. Nothing was removed — the types and their methods keep
  their signatures — but a dashboard reading them will go flat. The same applies
  to `with_socket_tuning` (`EpollConfig`), which reaches for the raw fd of a
  listener this process no longer owns; `armature-h1`'s own `TcpConfig` covers
  `nodelay`, backlog and `SO_REUSEPORT` (and sets the last of those *before*
  bind, where it actually takes effect). `with_socket_tuning` still applies on
  `listen_h2c`, which remains a hyper listener.
- `PipelineConfig::pipeline_flush` and `PipelineConfig::read_buffer_size`, both
  documented as wired, are inert on the `h1-backend` path: `armature-h1` writes
  each response as it is produced and grows its read buffer from a fixed chunk
  size, so it exposes no knob for either. Both fields still exist and still
  reach the HTTP/2 connections hyper serves.

### Fixed

- **HTTP/1.1-only HTTPS listeners no longer advertise ALPN `h2` and then hang
  up on it.** `TlsConfig` offers `h2, http/1.1` unconditionally, so
  `listen_https` and `listen_with_config` — which serve HTTP/1.1 only —
  negotiated `h2` with every modern browser and then closed the connection
  without a byte of HTTP. Both now strip `h2` from the offer, so the handshake
  settles on `http/1.1` and the connection is served. `listen_https_h2` is
  unaffected: it genuinely serves HTTP/2.

  This was pre-existing rather than introduced by the backend swap — hyper's
  HTTP/1.1 server also rejects an h2 preface — and the fix is applied on both
  paths, so an h2-only client now receives a `no_application_protocol` TLS
  alert instead of a successful handshake followed by silence. That is a
  behaviour change on the hyper path too, and a more diagnosable one.

- **`with_cors` was silently ignored by every TLS listener.** `listen_https`,
  `listen_https_h2`, `listen_with_config`, `listen_h2c` and `listen_dual_stack`
  all built their serve state with no CORS configuration, so an HTTPS server
  configured with `with_cors` sent no CORS headers at all. Only `listen_on`
  honoured it. Every listener now does. **This changes behaviour for existing
  HTTPS deployments**: CORS headers now appear on their responses. A registered
  `OPTIONS` route keeps working — see the next entry.
- **A registered `OPTIONS` route is no longer shadowed by CORS.** The preflight
  handler answered *every* `OPTIONS` request with 204 before the router was
  consulted, so configuring CORS made `Router::options` unreachable. It now
  intercepts only an actual preflight — an `OPTIONS` carrying
  `Access-Control-Request-Method`, which is what a browser sends and what the
  Fetch standard defines a preflight to be. Everything else routes normally,
  including the RFC 9110 section 9.3.7 sense of `OPTIONS` (ask what a resource
  supports), which had no way to be served at all while CORS was on.
- **HTTP/2 lost the client's address on the `h1-backend` path.** `H2Fallback`
  had no way to report which peer a connection came from, so every HTTP/2
  request arrived with `HttpRequest::peer` of `None` while HTTP/1.1 on the same
  socket kept a real one — silently sending `client_address` to the
  caller-controlled `X-Forwarded-For` header for rate limiting, deduplication
  and audit attribution. Fixed by passing the peer through the hook, which is a
  **breaking change to `armature-h1`'s `H2Fallback` trait** (see that crate's
  changelog).
- **`HttpRequest::client_address` could be spoofed via a repeated
  `X-Forwarded-For`.** It read a single field line, so where a proxy appends
  its own line rather than extending the client's — HAProxy's `option
  forwardfor` and several ingress configurations do this — the client's line
  won and `client_address` returned an address the caller chose. Repeated field
  lines are now joined per RFC 9110 §5.3 before the rightmost hop is selected,
  which is also the only reading that makes both backends agree.
- **`HttpRequest::client_address` fails closed on an empty or unparseable
  hop.** An empty element anywhere in the chain now yields `None` rather than
  being skipped. Skipping it shortened the list, and because the entry is chosen
  by counting from the *right*, a shorter list slid the index one position
  further left — onto an entry the client supplied, returned as the trusted
  address. A malformed hop means the chain is not the one the deployment was
  configured for, and the safe answer to that is no answer. **This changes
  behaviour**: a deployment whose ingress emits `a, , b` will now see `None`
  where it previously got an address.
- A declared `Content-Length` over the configured limit now returns this
  framework's `{"error":"Payload Too Large","status":413}` envelope with CORS
  headers, as every other transport does. `armature-h1`'s own body cap was
  configured with the same value and is evaluated before the service runs, so
  it answered first with a bare status line — leaving a browser doing a CORS
  upload with an opaque CORS failure instead of a 413.

## [0.8.5] - 2026-08-04

### Added

- `HttpRequest::peer: Option<SocketAddr>` — the address of the socket a request
  arrived on. This is the only client identifier a handler can trust: every
  address in a header (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`) is set by the
  caller, so anything that rate-limits, deduplicates, or logs by "client address"
  without it is keyed on a value the client chooses. `None` means genuinely
  unknown rather than a plausible-looking `0.0.0.0`, so a fabricated address
  cannot reach an audit log through an unwrap-shaped default.

  Populated by every serve path: HTTP/1.1, HTTPS, HTTP/2 and the ALPN-multiplexed
  listener carry it on the per-connection `ServeState`; HTTP/3 takes it from the
  QUIC connection's `remote_address()`; `micro` takes it from its accept loop.
  Two accept loops previously discarded the address outright.

  Additive, and not a breaking change: `HttpRequest` has a private field, so it
  was never constructible outside this crate by struct literal.

- `HttpRequest::with_peer` and `HttpRequest::client_address(trusted_proxy_depth)`.
  The latter answers "which address do I attribute this request to", given how
  many reverse proxies sit in front of the process, and exists so applications
  stop reimplementing the rule — which is easy to state and easy to get exactly
  backwards.

  `X-Forwarded-For` is *appended* to by each proxy, so the rightmost hops are the
  ones your own infrastructure added and the only ones worth believing. The
  client is selected `depth`-from-the-right (1-indexed). Taking the leftmost
  entry — the obvious reading of "the first one is the client" — is a spoof: a
  caller sends `X-Forwarded-For: 198.51.100.9`, the real proxy appends what it
  actually saw, and the leftmost entry is the fabrication. That defeats rate
  limiting (rotate it per request for a fresh bucket) and abuse attribution (name
  a victim and let them absorb it).

  A `depth` of `0` trusts no proxy, ignores the header, and uses the socket peer;
  that is the right default for a directly reachable process. A `depth` deeper
  than the chain actually present returns `None` rather than falling back to the
  peer, because the request did not traverse the proxies the deployment is
  configured for, and attributing it to the proxy would collapse every client
  into one bucket.

  This matches `forwarded_ip_at_depth` in `armature-ratelimit`, whose
  implementation of the same rule previously had to note that this crate exposed
  no peer to fall back to.

- Adopted the framework's criterion benchmarks that measure this crate: `core`, `arena`, `body`, `json`, `micro`, `pipeline`, `resilience`, `simd_parser` and `internal_overhead` moved here from the root package's `benches/`. Run them with `cargo bench -p armature-core --bench <name>`. The crate now sets `autobenches = false`, so a new file under `benches/` needs an explicit `[[bench]]` entry. `criterion` also gains the `async_tokio` feature: `internal_overhead`, `micro` and `resilience` drive async work through `Bencher::to_async`, which is feature-gated, so without it these benches do not compile outside the workspace.

## [0.8.4] - 2026-08-04

### Changed

- The `armature-h1` requirement names `0.2`. That release seals `Head` behind
  `Head::new` and `Head::target()`, which this crate never constructed or
  reassigned, so nothing here changes: the re-exported `ByteStr`, `HeaderId`
  and `Method` are the same types they were. It also carries the framing and
  deadline fixes that release documents — a handler `Transfer-Encoding` that
  does not frame its body no longer suppresses the writer's own framing, and
  a streamed response flushes when its source goes idle rather than waiting
  for a byte threshold.

  Note for anyone depending on both crates directly: `armature-core` now
  re-exports those types from `armature-h1 0.2`, so a direct
  `armature-h1 = "0.1"` alongside this release resolves two copies and the
  types will not be interchangeable. Move the direct requirement to `0.2`.

## [0.8.3] - 2026-08-04

### Fixed

- Requirements on sibling armature crates name a minor instead of `0`. Under
  Cargo's 0.x rules `version = "0"` matches any release ever made, and edition
  2024 selects the MSRV-aware resolver, so a consumer declaring an older
  `rust-version` was handed the oldest version satisfying it — resolving
  `armature-core = "0"` on Rust 1.89 produced `armature-core 0.2.3` while an
  explicit `armature-core = "0.8"` elsewhere in the same graph pulled 0.8.2.
  Two copies of core, and a build failing on symbols the older one lacks. Each
  0.x minor in this family is a breaking change, so the requirement now names
  one. No API change.

## [0.8.2] - 2026-08-04

### Fixed

- **Registration order decides between two overlapping parameterized routes
  again.** Both went into the same `matchit` tree, where the winner is chosen
  by specificity — static beats parameter beats catch-all — which is the
  opposite of this framework's first-registered-wins rule, and the fallback
  rescan could not correct it because it only considers routes the tree does
  not hold. Registering `/:x/:y` and then `/a/:z` handed `/a/q` to the *later*
  route. A parameterized pattern that overlaps an earlier one is now answered
  by the linear scan instead, which restores the order while leaving it in sole
  charge of everything the earlier pattern does not describe. Affects 0.8.0 and
  0.8.1.
- **Registering a route with 26 or more parameters no longer aborts the
  process.** `matchit` rewrites each non-catch-all parameter to a single letter
  starting at `a` and *panics* — it does not return an error — once a route
  needs one past `z`, so the `insert(..).is_err()` arm that exists to divert
  awkward patterns to the linear scan could not catch it. The count is checked
  before the insert, on the translated pattern, since a segment written with
  braces is a parameter to `matchit` while being invisible to `param_names`.
  Affects 0.8.0 and 0.8.1.

## [0.8.1] - 2026-08-03

### Changed

- **Behaviour — static assets:** a pre-compressed sibling (`.gz`, `.br`, …) is
  now ignored unless it can be *proven* fresh. Previously a sibling older than
  its source was served, and so was one whose freshness could not be
  established at all (the source's or the sibling's mtime being unreadable).
  Either case hands the client outdated bytes under the current `ETag` and
  `Last-Modified`, which caches then hold. When freshness is unprovable the
  server now compresses the current source on the fly, which is always correct
  and merely costs CPU. A sibling's own mtime and length also feed the `ETag`
  and the in-memory content-cache key, so rewriting only the artifact — the
  usual `gzip -k` re-run — no longer reuses the source-derived validator.
- **Behaviour — `handle_websocket`:** stream and handler errors now propagate
  through the `Result` instead of being logged and swallowed, so a caller can
  distinguish a clean client close from a protocol or handler failure. A
  received Close frame is passed to the handler for teardown and the close
  handshake is flushed before the stream is dropped, replacing the abortive TCP
  close peers previously observed (RFC 6455 §5.5.1).
- **Behaviour — `WebSocketRoom::broadcast`:** connections whose receivers have
  all been dropped are reaped instead of accumulating in the room forever.
- `From<tungstenite::Message>` maps a raw `Frame` to `Binary` rather than
  `Close`; the previous catch-all told handlers the peer was closing when it
  was not.
- `LoggerMiddleware` records `duration_ms` as a number, matching
  `RequestLoggerMiddleware`, instead of a unit-varying `Debug` string.

### Fixed

- Catch-all routes match zero remaining segments again, and a trailing slash no
  longer changes the outcome. `matchit` requires a catch-all to consume at least
  one segment and treats a trailing slash as significant, so `Router` had begun
  answering differently from `OptimizedRouter` — an invariant AGENTS.md states
  and `route_cache`'s precedence test exists to enforce. A differential test now
  drives a pattern/target matrix through both routers and compares which handler
  answered.
- Route-parameter names are interned once at registration. Every captured
  parameter on every request took a process-global mutex, and the comment
  claiming the compiled router already interned at registration was false.
- `interceptor::cache_key` folded the query in twice — once raw via the target,
  once sorted — defeating the canonicalization it documents, so `?a=1&b=2` and
  `?b=2&a=1` were separate entries. `CacheKey::from_request` could also collide
  `?a=1%26b%3D2` with `?a=1&b=2` and serve one request another's body.
- `clone_response` shares the cached body instead of copying it on every hit.
- `HeaderMap` by-name lookups no longer allocate a `HeaderId::Other` per call for
  a custom name, which had made them strictly worse than the `HashMap` they
  replaced.
- Static assets resolve against `path_only()`, so a cache-busting `?v=2` no
  longer 404s, and the serve path no longer makes blocking `canonicalize`,
  `exists` and `is_dir` syscalls on the async executor.
- `param_intern` is hard-capped. `push_param` and `from_parts` let
  request-derived names reach an interner whose own documentation forbids
  exactly that.
- `RouteConstraints::validate` rejects a non-UTF-8 parameter rather than
  skipping the constraint, and `simd_parser` reports truncated input instead of
  fabricating a `GET /`.

### Breaking — `0.7.0` → `0.8.0`

The request and response types are now backed by `Bytes` rather than owned
`String`s and `Vec<u8>`s, and the work the serve path used to do eagerly is done
on demand or not at all.

- `HttpRequest.method` is a `Method` (was `String`). Constructors take
  `impl Into<Method>`, so `HttpRequest::new("GET", …)` and
  `HttpRequest::new("GET".to_string(), …)` both still compile. `method_str()`
  gives a `&str` and `req.method == "GET"` still works. Method tokens are now
  matched case-sensitively per RFC 9110 §9.1, and routing rejects CONNECT and
  TRACE rather than mapping them onto a routable method.
- `HttpRequest.path` is a `ByteStr` (was `String`). It derefs to `str`, so most
  uses are unaffected; `path_str()` is the explicit accessor. It now holds the
  *raw target*, query string included — `path_only()` is what routing matches on.
- `HttpRequest.body` and `HttpResponse.body` are `Bytes` (were `Vec<u8>`), and
  the private `body_bytes` shadow field is gone, so the two can no longer
  disagree about which holds the body. `body_slice()` returns `&[u8]`;
  `body_bytes()`, `set_body_bytes()`, `has_bytes_body()` and `body_ref()` remain
  as forwarders. `HttpResponse::with_capacity`'s capacity argument is now
  ignored: `Bytes` is handed a finished buffer rather than grown in place.
- `HttpRequest.query_params` is removed. `query()` returns a lazily parsed
  `QueryView<'_>`, `query_param(name)` replaces the old `query(name)`,
  `query_string()` gives the raw query and `push_query_param` appends an encoded
  pair. Repeated keys are all preserved in client order rather than collapsing
  to the last. `from_parts` still accepts a `query_params` argument and ignores
  it.
- `HttpRequest.path_params` is `RouteParams = SmallVec<[(&'static str, Bytes); 4]>`.
  `param(name)` returns `Option<&str>` (was `Option<&String>`), `param_bytes`
  returns the raw span, and `push_param`/`set_params` replace map insertion.
  `RouteParamsExt` adds `get_str`/`get_bytes` for by-name lookup.
- `HeaderMap` stores `(HeaderId, Bytes)`. `get` returns `Option<&str>` and
  yields `None` for a value that is not UTF-8 — `get_bytes` returns those.
  `remove` returns `Option<Bytes>`. Custom header names are lowercased at insert,
  so `to_hash_map()`, `keys()` and `iter()` report canonical names.
- `Router::match_route` returns `Option<(BoxedHandler, RouteParams)>` and
  `RouteConstraints::validate` takes `&RouteParams`.
- `zero_cost::Method` and `zero_cost::RequestPath` wrap `Method`/`ByteStr`;
  `extractors::RawBody` wraps `Bytes`; `extractors::Method` is renamed
  `MethodExtractor` to avoid colliding with the re-exported `Method`.

### Added

- `armature-core` re-exports `Method`, `ByteStr`, `HeaderId` and `header_id` from
  the new `armature-h1` crate, plus `bytes::Bytes`, so downstream crates can name
  the body type without taking their own `bytes` dependency.
- `query` module (`QueryView`) and `param_intern` module (leak-once interning of
  route parameter names, bounded by the route table rather than by traffic).

### Performance

- Dispatch goes through one `matchit` tree per routable method instead of a
  linear scan with a per-candidate method string comparison. Registration order
  still decides precedence: patterns `matchit` rejects fall back to the scan, and
  a static route an earlier same-method route already answers is left out of the
  tree, so `matchit`'s static-over-parameter preference cannot override
  first-registered-wins.
- `Extensions` is a `SmallVec` with eight inline slots instead of a `HashMap`.
- The query string is not parsed or percent-decoded unless a handler reads it.
- The serve path no longer copies the request body out of hyper's `Bytes`, and
  header values are inserted without a `String` allocation per value.
- Serving a response-cache hit clones the stored `Bytes` instead of copying it.

### Migration

`tokio::spawn` inside handlers is unaffected by this release; the `Send`-bound
change is a later one.
- Static asset serving no longer makes blocking `std::fs` calls on the async
  request path, and stats each inode once per request rather than up to four
  times.
- Lifecycle hook dispatch no longer holds the hook-registry read lock across
  hook `await`s, which starved concurrent registration under a write-preferring
  lock, deadlocked a hook that registered another hook, and caused
  `register_on_init_sync` to silently drop hooks registered from inside one.

### Removed

- **Breaking — `0.6.0` → `0.7.0`:** removed the `tower_compat` module and the
  `tower`/`tower-service` dependencies. The module existed solely for Tower
  interop — `ArmatureService`, `HyperServiceAdapter`, `ServiceFactory` and
  `ArmatureLayerService` implemented `tower_service::Service`, `ArmatureLayer`
  implemented `tower::Layer`, and `tower_stats()`/`TowerStats` counted
  conversions — which pulled the whole `tower` façade (plus its unused `util`
  feature) into every `armature-core` build for a single trait impl. The
  `http`-crate conversion traits that lived alongside it (`IntoHttpRequest`,
  `FromHttpRequest`, `IntoHttpResponse`, `HttpResponseFromHttp`, `HeaderMapExt`,
  `ArmatureHeaderMapExt`) are removed with it; they had no consumers outside the
  module. No in-tree crate, example, or template referenced any of it.
