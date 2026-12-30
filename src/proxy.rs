//! Port proxy: expose a server running *inside* a sandbox through the one port
//! the HF Jobs proxy (FRP) forwards to this job.
//!
//! Why this exists
//! ---------------
//! FRP routes `https://<job_id>--<port>.hf.jobs` to a single pre-registered port
//! in the job (the sandbox server, 49983). In **host mode** that one job hosts
//! many sandboxes, and FRP can't address them individually — so the demux has to
//! happen here. On top of that, host-mode sandboxes are Landlock-confined and
//! **cannot bind a TCP port** (see `landlock.rs`); they can only create files in
//! their own home. So a sandbox that wants to expose a server binds a **unix
//! socket** in its home and we reach it from here (we run as root, outside any
//! sandbox's Landlock domain).
//!
//! Routes:
//!   ANY /v1/proxy/<port>/<path...>                 → dedicated: TCP 127.0.0.1:<port>
//!   ANY /v1/sandboxes/<id>/proxy/<port>/<path...>  → host: unix socket in the home
//!
//! An upgrade request (WebSocket: `Upgrade` plus `Connection: upgrade`) replays the
//! request head to the backend. Only if the backend answers `101 Switching Protocols`
//! do we splice raw bytes in both directions for the life of the connection: the inner
//! server performs the handshake, we only move bytes. Any other answer is relayed as a
//! single response and the connection is closed, like a plain request.
//!
//! Any other request is forwarded alone: its head (with `Connection: close`) and its
//! `Content-Length` body, then the response is relayed until the backend closes, and
//! the client connection is closed with it. The front door's clients (the Jobs proxy)
//! reuse connections, so splicing a plain request would hand every later request on
//! that connection, other endpoints and their auth headers included, to the inner server.
//!
//! Because we connect as root to a path the sandbox controls, the host-mode
//! lookup is descriptor-relative and symlink-refusing, and the peer's uid is
//! checked — see `open_sandbox_socket`.

use std::ffi::OsStr;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Component, Path};
use std::sync::Arc;

use crate::http::{Request, ResponseWriter, BODY_TIMEOUT};
use crate::sandboxes::SandboxEntry;

/// Conventional location, inside a sandbox home, where the sandbox binds its
/// per-port unix sockets. Exposed to sandbox processes as `$SBX_PROXY_DIR`.
pub const PROXY_SUBDIR: &str = ".sbx/proxy";

/// A backend connection to the in-sandbox server: a TCP socket (dedicated mode)
/// or a unix socket in the sandbox home (host mode).
enum Backend {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl Backend {
    fn try_clone(&self) -> io::Result<Backend> {
        match self {
            Backend::Tcp(s) => s.try_clone().map(Backend::Tcp),
            Backend::Unix(s) => s.try_clone().map(Backend::Unix),
        }
    }

    fn shutdown(&self, how: Shutdown) {
        let _ = match self {
            Backend::Tcp(s) => s.shutdown(how),
            Backend::Unix(s) => s.shutdown(how),
        };
    }

    fn set_read_timeout(&self, timeout: Option<std::time::Duration>) {
        let _ = match self {
            Backend::Tcp(s) => s.set_read_timeout(timeout),
            Backend::Unix(s) => s.set_read_timeout(timeout),
        };
    }
}

impl Read for Backend {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Backend::Tcp(s) => s.read(buf),
            Backend::Unix(s) => s.read(buf),
        }
    }
}

impl Write for Backend {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Backend::Tcp(s) => s.write(buf),
            Backend::Unix(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Backend::Tcp(s) => s.flush(),
            Backend::Unix(s) => s.flush(),
        }
    }
}

/// Split "<port>/<rest...>" out of the path tail after the `proxy` segment.
/// Returns (port, "/rest"). A bare "<port>" maps to "/".
///
/// The port is parsed here, in both modes, so nothing downstream ever
/// interpolates a request-supplied string into a filesystem path.
fn split_target(segments: &[&str]) -> Option<(u16, String)> {
    let (port, rest) = segments.split_first()?;
    let port: u16 = port.parse().ok().filter(|p| *p > 0)?;
    let path = if rest.is_empty() { "/".to_string() } else { format!("/{}", rest.join("/")) };
    Some((port, path))
}

/// Open the sandbox's socket for `port` without following symlinks anywhere.
///
/// The sandbox owns `<home>/.sbx/proxy` — it has to, so its own code can bind
/// sockets there — so every component of that path is attacker-controlled from
/// the server's point of view. Resolving it by name would let a sandbox point
/// this root-privileged `connect` at a sibling's socket, or at any privileged
/// socket visible on the host. So: walk down from the home descriptor with
/// `O_NOFOLLOW`, pin the final inode with `O_PATH`, check it really is a socket
/// owned by this sandbox, and connect through the pinned descriptor rather than
/// the name (which closes the swap-it-after-the-check race).
fn open_sandbox_socket(entry: &SandboxEntry, port: u16) -> io::Result<std::fs::File> {
    let root = crate::fsutil::ScopedRoot::open(Path::new(&entry.home), entry.uid)?;
    let mut dir = None;
    for component in Path::new(PROXY_SUBDIR).components() {
        let Component::Normal(name) = component else { continue };
        let parent = dir.as_ref().map(|d: &std::fs::File| d.as_raw_fd()).unwrap_or_else(|| root.dir_fd());
        dir = Some(crate::fsutil::open_dir_at(parent, name)?);
    }
    let dir = dir.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty proxy subdir"))?;

    let socket = crate::fsutil::open_path_at(dir.as_raw_fd(), OsStr::new(&format!("{port}.sock")))?;
    let metadata = socket.metadata()?;
    if metadata.file_type().is_symlink() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "socket path is a symlink"));
    }
    if metadata.mode() & libc::S_IFMT != libc::S_IFSOCK {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a unix socket"));
    }
    if metadata.uid() != entry.uid {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "socket is not owned by this sandbox"));
    }
    Ok(socket)
}

/// Confirm the process on the other end really is this sandbox.
///
/// Belt to the braces of [`open_sandbox_socket`]: even if a future change let a
/// name slip back into the lookup, a connection to anything not running as the
/// sandbox's uid is refused here.
fn check_peer_uid(stream: &UnixStream, expected_uid: u32) -> io::Result<()> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if cred.uid != expected_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("peer runs as uid {}, expected the sandbox's uid {expected_uid}", cred.uid),
        ));
    }
    Ok(())
}

/// Connect to the in-sandbox backend for `port`. Host mode (sandbox given) →
/// unix socket `<home>/.sbx/proxy/<port>.sock`; dedicated → TCP `127.0.0.1:<port>`.
fn connect_backend(sandbox: Option<&Arc<SandboxEntry>>, port: u16) -> io::Result<Backend> {
    match sandbox {
        Some(entry) => {
            let socket = open_sandbox_socket(entry, port)?;
            // Connecting through /proc/self/fd lands on the inode we just
            // vetted; it does not re-walk the path, so the socket cannot be
            // swapped for a symlink between the check and the connect.
            let stream = UnixStream::connect(crate::fsutil::proc_fd_path(&socket))?;
            check_peer_uid(&stream, entry.uid)?;
            Ok(Backend::Unix(stream))
        }
        // Dedicated mode: the job *is* the sandbox, so there is no second tenant
        // to be confused about — a plain loopback connect is what we want.
        None => TcpStream::connect(("127.0.0.1", port)).map(Backend::Tcp),
    }
}

/// Build the request head to send to the backend: the request line (with the
/// `/v1/.../proxy/<port>` prefix stripped) plus the forwarded headers.
fn build_head(request: &Request, forward_path: &str, upgrade: bool) -> Vec<u8> {
    let mut head = Vec::with_capacity(256);
    let target = if request.raw_query.is_empty() {
        forward_path.to_string()
    } else {
        format!("{forward_path}?{}", request.raw_query)
    };
    head.extend_from_slice(format!("{} {} HTTP/1.1\r\n", request.method, target).as_bytes());
    for (name, value) in &request.headers {
        // Drop auth headers for this hop; everything else (Host, Upgrade,
        // Sec-WebSocket-*, Content-Length, ...) is forwarded verbatim.
        if matches!(name.as_str(), "x-sandbox-token" | "authorization") {
            continue;
        }
        // A plain request gets exactly one response: the backend must close after it.
        // `Expect: 100-continue` is dropped too: the body is sent without waiting.
        if !upgrade && matches!(name.as_str(), "connection" | "keep-alive" | "expect") {
            continue;
        }
        head.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    if !upgrade {
        head.extend_from_slice(b"connection: close\r\n");
    }
    head.extend_from_slice(b"\r\n");
    head
}

/// Handle a proxy request: connect to the backend, replay the head, then splice.
pub fn handle_proxy(
    sandbox: Option<&Arc<SandboxEntry>>,
    segments: &[&str],
    request: &Request,
    reader: &mut BufReader<TcpStream>,
    resp: &mut ResponseWriter,
) -> io::Result<()> {
    let Some((port, forward_path)) = split_target(segments) else {
        return resp.error(404, "proxy target must be /proxy/<port>/<path>, with port in 1-65535");
    };

    let backend = match connect_backend(sandbox, port) {
        Ok(b) => b,
        Err(e) => return resp.error(502, &format!("cannot reach port {port} in sandbox: {e}")),
    };

    // From here on we own the raw socket: no more ResponseWriter framing.
    let upgrade = request.header("upgrade").is_some()
        && request.header("connection").is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade")));
    let head = build_head(request, &forward_path, upgrade);
    if !upgrade {
        return relay_one_request(backend, &head, request.content_length, reader, resp);
    }
    let mut backend_wr = backend.try_clone()?;
    let mut backend_rd = BufReader::new(backend);
    let mut outer_wr = resp.hijack()?;
    backend_wr.write_all(&head)?;
    backend_wr.flush()?;

    // Splice only once the backend has switched protocols. Any other answer gets the
    // plain-request treatment: one response, `Connection: close`, then close. A splice
    // after a normal response would hand the client's later requests to the backend.
    backend_rd.get_ref().set_read_timeout(Some(BODY_TIMEOUT));
    let response_head = read_response_head(&mut backend_rd)?;
    if status_code(&response_head) != Some(101) {
        outer_wr.write_all(&close_response_head(&response_head))?;
        match content_length(&response_head) {
            Some(n) => io::copy(&mut backend_rd.by_ref().take(n), &mut outer_wr)?,
            None => io::copy(&mut backend_rd, &mut outer_wr).unwrap_or(0),
        };
        backend_rd.get_ref().shutdown(Shutdown::Both);
        let _ = outer_wr.shutdown(Shutdown::Both);
        return Ok(());
    }
    backend_rd.get_ref().set_read_timeout(None);
    outer_wr.write_all(&response_head)?;

    let mut outer_rd = reader.get_ref().try_clone()?;
    // Clear the pre-auth deadlines now the connection is an established tunnel.
    // A WebSocket is legitimately idle for long stretches, and the request-head
    // timeout that protects the front door would tear it down. Concurrency is
    // bounded by the connection cap instead.
    let _ = outer_rd.set_read_timeout(None);
    let _ = outer_wr.set_write_timeout(None);

    // Anything BufReader prefetched past the request head is the first client frames:
    // forward it before we start copying from the raw socket.
    let leftover = reader.buffer().to_vec();
    let leftover_len = leftover.len();
    backend_wr.write_all(&leftover)?;
    backend_wr.flush()?;
    reader.consume(leftover_len);

    // client → backend (request body, then WebSocket/streamed frames)
    let pump = std::thread::spawn(move || {
        let _ = io::copy(&mut outer_rd, &mut backend_wr);
        // Client hung up: stop the backend from waiting on more input.
        backend_wr.shutdown(Shutdown::Write);
        let _ = outer_rd.shutdown(Shutdown::Read);
    });

    // backend → client (the frame stream, starting with anything already buffered)
    let _ = io::copy(&mut backend_rd, &mut outer_wr);
    // Backend closed: tear down the other direction so the pump thread unblocks.
    backend_rd.get_ref().shutdown(Shutdown::Both);
    let _ = outer_wr.shutdown(Shutdown::Both);
    let _ = pump.join();
    Ok(())
}

/// Forward one plain request (head + `Content-Length` body) and relay its response
/// with `Connection: close` until the backend closes, then close the client connection.
/// Bytes the client sent after this request's body (a pipelined or reused-connection
/// request) never reach the backend.
fn relay_one_request(
    backend: Backend,
    head: &[u8],
    content_length: u64,
    reader: &mut BufReader<TcpStream>,
    resp: &mut ResponseWriter,
) -> io::Result<()> {
    let mut backend_wr = backend.try_clone()?;
    let mut backend_rd = BufReader::new(backend);
    let mut outer_wr = resp.hijack()?;
    backend_wr.write_all(head)?;
    io::copy(&mut reader.by_ref().take(content_length), &mut backend_wr)?;
    backend_wr.flush()?;
    // Tell the client this connection ends with the response, whatever the backend
    // says, so it does not send another request we would never read.
    if let Ok(response_head) = read_response_head(&mut backend_rd) {
        outer_wr.write_all(&close_response_head(&response_head))?;
        let _ = io::copy(&mut backend_rd, &mut outer_wr);
    }
    backend_rd.get_ref().shutdown(Shutdown::Both);
    let _ = outer_wr.shutdown(Shutdown::Both);
    Ok(())
}

/// Largest response head we relay: status line plus headers.
const MAX_RESPONSE_HEAD: usize = 64 * 1024;

/// Read a response head (status line and headers, up to the blank line) from the backend.
fn read_response_head(rd: &mut BufReader<Backend>) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    loop {
        if rd.by_ref().take(MAX_RESPONSE_HEAD as u64).read_until(b'\n', &mut head)? == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "backend closed before a response"));
        }
        if head.ends_with(b"\n\r\n") || head.ends_with(b"\n\n") {
            return Ok(head);
        }
        if head.len() > MAX_RESPONSE_HEAD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "response head too large"));
        }
    }
}

fn header_lines(head: &[u8]) -> impl Iterator<Item = &[u8]> {
    head.split(|&b| b == b'\n').skip(1).map(|l| l.strip_suffix(b"\r").unwrap_or(l)).filter(|l| !l.is_empty())
}

fn header_value<'a>(line: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let colon = line.iter().position(|&b| b == b':')?;
    line[..colon].trim_ascii().eq_ignore_ascii_case(name.as_bytes()).then(|| line[colon + 1..].trim_ascii())
}

fn status_code(head: &[u8]) -> Option<u16> {
    let status_line = head.split(|&b| b == b'\n').next()?;
    std::str::from_utf8(status_line).ok()?.split_whitespace().nth(1)?.parse().ok()
}

fn content_length(head: &[u8]) -> Option<u64> {
    header_lines(head)
        .find_map(|l| header_value(l, "content-length"))
        .and_then(|v| std::str::from_utf8(v).ok()?.parse().ok())
}

/// The response head with the backend's `Connection` / `Keep-Alive` replaced by `Connection: close`.
fn close_response_head(head: &[u8]) -> Vec<u8> {
    let status_line = head.split(|&b| b == b'\n').next().unwrap_or_default();
    let mut out = Vec::with_capacity(head.len() + 20);
    out.extend_from_slice(status_line.strip_suffix(b"\r").unwrap_or(status_line));
    out.extend_from_slice(b"\r\n");
    for line in header_lines(head) {
        if header_value(line, "connection").is_some() || header_value(line, "keep-alive").is_some() {
            continue;
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"connection: close\r\n\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

    /// A sandbox home laid out like a real one, plus an `outside` directory
    /// standing in for anything else on the host.
    fn layout() -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir().join(format!(
            "sbx-proxy-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let home = base.join("home");
        let outside = base.join("outside");
        std::fs::create_dir_all(home.join(PROXY_SUBDIR)).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        (base, home, outside)
    }

    fn entry(home: &Path) -> SandboxEntry {
        SandboxEntry {
            id: "test".to_string(),
            uid: unsafe { libc::geteuid() },
            home: home.to_string_lossy().into_owned(),
            created_at_ms: 0,
            env: HashMap::new(),
            max_procs: 16,
            max_mem_mb: 16,
            token: "sandbox-capability-token".to_string(),
            confinement: crate::sandboxes::Confinement::UidOnly,
            deleted: std::sync::Mutex::new(false),
            network: None,
            last_activity_ms: AtomicI64::new(0),
            idle_timeout_ms: 0,
        }
    }

    #[test]
    fn a_plain_request_is_proxied_alone_and_the_connection_closed() {
        use std::io::BufWriter;
        use std::net::TcpListener;

        // Backend that would happily serve several requests on one keep-alive connection.
        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = backend.local_addr().unwrap().port();
        let seen = std::thread::spawn(move || {
            let (mut stream, _) = backend.accept().unwrap();
            stream.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
            }
            stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok").unwrap();
            // Anything else the proxy sends before we close would be a leaked request.
            if let Ok(n) = stream.read(&mut buf) {
                got.extend_from_slice(&buf[..n]);
            }
            String::from_utf8_lossy(&got).into_owned()
        });

        // Front door: one client connection carrying two requests back to back.
        let front = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = front.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(
                format!(
                    "POST /v1/proxy/{port}/step HTTP/1.1\r\nhost: x\r\ncontent-length: 2\r\n\r\n{{}}\
                     POST /v1/exec HTTP/1.1\r\nhost: x\r\nauthorization: Bearer secret\r\ncontent-length: 0\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
            let mut reply = String::new();
            c.read_to_string(&mut reply).unwrap(); // returns only once the proxy closes
            reply
        });

        let (stream, _) = front.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = BufWriter::new(stream);
        let request = crate::http::read_request(&mut reader).unwrap().unwrap();
        let segments: Vec<&str> = request.path.trim_start_matches('/').split('/').skip(2).collect();
        let mut resp = ResponseWriter::new(&mut writer, request.keep_alive);
        handle_proxy(None, &segments, &request, &mut reader, &mut resp).unwrap();

        let reply = client.join().unwrap();
        let seen = seen.join().unwrap();
        assert!(!seen.contains("secret") && !seen.contains("/v1/exec"), "a second request leaked: {seen:?}");
        assert!(seen.ends_with("\r\n\r\n{}"), "backend got more than one request: {seen:?}");
        assert!(seen.starts_with("POST /step HTTP/1.1\r\n"), "backend got {seen:?}");
        assert!(seen.contains("connection: close\r\n"));
        assert!(reply.ends_with("ok"), "client got {reply:?}");
    }

    /// Serve one front-door connection through `handle_proxy`, as the main loop would.
    fn serve_one_front_connection(front: std::net::TcpListener) {
        use std::io::BufWriter;
        let (stream, _) = front.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = BufWriter::new(stream);
        let request = crate::http::read_request(&mut reader).unwrap().unwrap();
        let segments: Vec<&str> = request.path.trim_start_matches('/').split('/').skip(2).collect();
        let mut resp = ResponseWriter::new(&mut writer, request.keep_alive);
        handle_proxy(None, &segments, &request, &mut reader, &mut resp).unwrap();
    }

    #[test]
    fn an_upgrade_answered_without_101_is_not_spliced() {
        use std::net::TcpListener;

        // Backend that answers the upgrade with a normal keep-alive response.
        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = backend.local_addr().unwrap().port();
        let seen = std::thread::spawn(move || {
            let (mut stream, _) = backend.accept().unwrap();
            stream.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
            }
            stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: keep-alive\r\n\r\nok").unwrap();
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            String::from_utf8_lossy(&got).into_owned()
        });

        let front = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = front.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(
                format!(
                    "GET /v1/proxy/{port}/ws HTTP/1.1\r\nhost: x\r\nconnection: Upgrade\r\nupgrade: websocket\r\n\r\n\
                     POST /v1/exec HTTP/1.1\r\nhost: x\r\nauthorization: Bearer secret\r\ncontent-length: 0\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
            let mut reply = String::new();
            c.read_to_string(&mut reply).unwrap();
            reply
        });

        serve_one_front_connection(front);
        let reply = client.join().unwrap();
        let seen = seen.join().unwrap();
        assert!(!seen.contains("secret") && !seen.contains("/v1/exec"), "a second request leaked: {seen:?}");
        assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "client got {reply:?}");
        assert!(reply.contains("connection: close\r\n") && !reply.contains("keep-alive"), "client got {reply:?}");
        assert!(reply.ends_with("\r\n\r\nok"), "client got {reply:?}");
    }

    #[test]
    fn an_upgrade_answered_with_101_is_spliced() {
        use std::net::TcpListener;

        // Backend that switches protocols, then echoes one frame.
        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = backend.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = backend.accept().unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
            }
            stream
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\n\r\n")
                .unwrap();
            let n = stream.read(&mut buf).unwrap();
            stream.write_all(&buf[..n]).unwrap();
        });

        let front = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = front.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(
                format!(
                    "GET /v1/proxy/{port}/ws HTTP/1.1\r\nhost: x\r\nconnection: Upgrade\r\nupgrade: websocket\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
            let mut head = Vec::new();
            let mut buf = [0u8; 4096];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = c.read(&mut buf).unwrap();
                head.extend_from_slice(&buf[..n]);
            }
            c.write_all(b"ping").unwrap();
            let mut rest = String::new();
            c.read_to_string(&mut rest).unwrap();
            (String::from_utf8_lossy(&head).into_owned(), rest)
        });

        serve_one_front_connection(front);
        let (head, rest) = client.join().unwrap();
        assert!(head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"), "client got {head:?}");
        assert_eq!(rest, "ping");
    }

    #[test]
    fn port_must_be_a_number_in_range() {
        assert_eq!(split_target(&["8000"]), Some((8000, "/".to_string())));
        assert_eq!(split_target(&["8000", "ws"]), Some((8000, "/ws".to_string())));
        for bad in ["", "0", "65536", "-1", "abc", "..", "8000.sock", "08000\n"] {
            assert!(split_target(&[bad]).is_none(), "{bad:?} was accepted as a port");
        }
    }

    #[test]
    fn a_real_socket_owned_by_the_sandbox_is_accepted() {
        let (base, home, _) = layout();
        let _listener = UnixListener::bind(home.join(PROXY_SUBDIR).join("8000.sock")).unwrap();

        assert!(open_sandbox_socket(&entry(&home), 8000).is_ok());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_symlinked_socket_is_refused() {
        let (base, home, outside) = layout();
        // The sandbox's own code can write here, so it can plant this link.
        let _victim = UnixListener::bind(outside.join("victim.sock")).unwrap();
        std::os::unix::fs::symlink(outside.join("victim.sock"), home.join(PROXY_SUBDIR).join("8000.sock")).unwrap();

        assert!(open_sandbox_socket(&entry(&home), 8000).is_err());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_symlinked_proxy_directory_is_refused() {
        let (base, home, outside) = layout();
        let _victim = UnixListener::bind(outside.join("8000.sock")).unwrap();
        // Replace <home>/.sbx/proxy itself with a link to somewhere else.
        std::fs::remove_dir_all(home.join(PROXY_SUBDIR)).unwrap();
        std::os::unix::fs::symlink(&outside, home.join(PROXY_SUBDIR)).unwrap();

        assert!(open_sandbox_socket(&entry(&home), 8000).is_err());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_non_socket_is_refused() {
        let (base, home, _) = layout();
        std::fs::write(home.join(PROXY_SUBDIR).join("8000.sock"), b"not a socket").unwrap();

        assert!(open_sandbox_socket(&entry(&home), 8000).is_err());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_socket_owned_by_another_uid_is_refused() {
        let (base, home, _) = layout();
        let _listener = UnixListener::bind(home.join(PROXY_SUBDIR).join("8000.sock")).unwrap();
        // Claim the sandbox runs as a different uid than the socket's owner.
        let mut foreign = entry(&home);
        foreign.uid = foreign.uid.wrapping_add(1);

        assert!(open_sandbox_socket(&foreign, 8000).is_err());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn connecting_through_the_pinned_descriptor_reaches_the_backend() {
        let (base, home, _) = layout();
        let listener = UnixListener::bind(home.join(PROXY_SUBDIR).join("8000.sock")).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).unwrap();
            stream.write_all(b"pong").unwrap();
            buf
        });

        let backend = connect_backend(Some(&Arc::new(entry(&home))), 8000).unwrap();
        let Backend::Unix(mut stream) = backend else { panic!("expected a unix backend") };
        stream.write_all(b"ping!").unwrap();
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).unwrap();

        assert_eq!(&reply, b"pong");
        assert_eq!(&server.join().unwrap(), b"ping!");
        std::fs::remove_dir_all(base).unwrap();
    }
}
