//! Command execution: foreground (streamed NDJSON events) and background
//! processes tracked in a registry.

use std::collections::HashMap;
use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::process::CommandExt;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use crate::http::{read_body, Request, ResponseWriter};
use crate::{now_ms, State};

/// Heartbeat interval for long-silent streams, to keep the proxy connection alive.
const PING_INTERVAL: Duration = Duration::from_secs(15);
/// Maximum time to wait for stdout/stderr reader threads after the process exits.
///
/// In the normal case the pipes close immediately and all output is emitted before
/// Exit. A bounded timeout avoids hanging forever when grandchildren inherit pipes.
const OUTPUT_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// Keepalive frame written on stream timeout (kept identical across all streams).
const PING_CHUNK: &[u8] = b"{\"event\":\"ping\"}\n";
/// How many output chunks may sit between the command and the client.
///
/// The channel used to be unbounded, so a command producing faster than the
/// client reads was buffered in the server's heap: a client that stopped reading
/// a 50 MiB producer took server RSS to ~52 MiB, per connection, on a host
/// shared by dozens of sandboxes. Bounding it applies backpressure through the
/// pipe to the command instead -- the command slows down rather than the server
/// growing, which is how `docker logs` behaves and the right trade here.
///
/// 64 chunks of up to 32 KiB is ~2 MiB, comfortably more than any interactive
/// command produces between reads.
const OUTPUT_QUEUE_CHUNKS: usize = 64;

#[derive(Clone)]
pub enum Event {
    Stdout(String),
    Stderr(String),
    Exit(ExitInfo),
}

#[derive(Clone, Copy)]
pub struct ExitInfo {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: i64,
}

impl Event {
    fn to_line(&self) -> String {
        let mut line = match self {
            Event::Stdout(d) => serde_json::json!({"event": "stdout", "data": d}).to_string(),
            Event::Stderr(d) => serde_json::json!({"event": "stderr", "data": d}).to_string(),
            Event::Exit(info) => serde_json::json!({
                "event": "exit",
                "exit_code": info.exit_code,
                "signal": info.signal,
                "timed_out": info.timed_out,
                "duration_ms": info.duration_ms,
            })
            .to_string(),
        };
        line.push('\n');
        line
    }
}

pub struct ExecSpec {
    pub argv: Vec<String>,
    /// The original `cmd` value verbatim (string or argv array), preserved so the
    /// `/processes` API can round-trip it back to the client unchanged.
    pub cmd_json: serde_json::Value,
    pub env: HashMap<String, String>,
    pub cwd: Option<String>,
    pub timeout_secs: Option<f64>,
    pub stdin: Option<String>,
    pub background: bool,
    pub tag: Option<String>,
    /// When set, the command runs inside that sandbox: its uid, its home as cwd,
    /// a scrubbed environment and per-sandbox rlimits (see sandboxes module).
    pub sandbox: Option<Arc<crate::sandboxes::SandboxEntry>>,
    /// Network policy for the command: the sandbox's in host mode, the job's
    /// (`SBX_NETWORK`) in dedicated mode. None means unrestricted.
    pub network: Option<Arc<crate::network::Network>>,
    /// Dedicated mode: the unprivileged user the command runs as. None means
    /// the server's own user (host mode, or a server that is not root).
    pub user: Option<Arc<crate::sandboxes::DedicatedUser>>,
}

struct SpawnedCommand {
    child: Child,
    handle: Arc<ProcHandle>,
    output_done: Receiver<()>,
}

impl ExecSpec {
    pub fn from_json(body: &serde_json::Value) -> Result<Self, String> {
        // `shell` makes the shell-vs-argv choice explicit; when omitted it is inferred
        // from the type of `cmd` (string → shell, array → argv) for backward compatibility.
        // When set, it is authoritative and the type of `cmd` must match it.
        let shell = body.get("shell").and_then(|v| v.as_bool());
        let argv: Vec<String> = match (shell, body.get("cmd")) {
            (Some(true) | None, Some(serde_json::Value::String(s))) => {
                vec!["/bin/sh".to_string(), "-c".to_string(), s.clone()]
            }
            (Some(false) | None, Some(serde_json::Value::Array(items))) => {
                let argv: Vec<String> = items
                    .iter()
                    .map(|v| v.as_str().map(String::from).ok_or("cmd array items must be strings"))
                    .collect::<Result<_, _>>()?;
                if argv.is_empty() {
                    return Err("cmd array must not be empty".into());
                }
                argv
            }
            (Some(true), _) => return Err("shell=true requires 'cmd' to be a string".into()),
            (Some(false), _) => return Err("shell=false requires 'cmd' to be an array of strings".into()),
            (None, _) => return Err("missing 'cmd' (string or array of strings)".into()),
        };
        Ok(ExecSpec {
            argv,
            cmd_json: body.get("cmd").cloned().unwrap_or(serde_json::Value::Null),
            env: crate::json_string_map(body, "env"),
            cwd: body.get("cwd").and_then(|v| v.as_str()).map(String::from),
            timeout_secs: body.get("timeout").and_then(|v| v.as_f64()),
            stdin: body.get("stdin").and_then(|v| v.as_str()).map(String::from),
            background: body.get("background").and_then(|v| v.as_bool()).unwrap_or(false),
            tag: body.get("tag").and_then(|v| v.as_str()).map(String::from),
            sandbox: None,
            network: None,
            user: None,
        })
    }
}

// x86_64 syscall numbers (build target is x86_64-unknown-linux-musl).
const SYS_PIDFD_OPEN: libc::c_long = 434;
const SYS_PIDFD_SEND_SIGNAL: libc::c_long = 424;

/// A handle on a spawned command that survives PID reuse.
///
/// A raw PID stops identifying a process the moment it exits, and the kernel may
/// then hand the number to something else. The timeout watcher used to sleep for
/// the full timeout and *then* signal a PID captured when the command started --
/// as root, in a container where we are PID 1, so a recycled PID could belong to
/// anything. A pidfd refers to the process itself, so the liveness check and the
/// signal to the leader cannot land on a stranger.
///
/// The PID is still kept, for the process-group sweep that catches the
/// command's children: `pgid == pid` because commands are spawned with
/// `process_group(0)`. Signalling and reaping share a mutex, so the group
/// cannot be recycled between a liveness check and its signal.
struct ProcHandle {
    pid: u32,
    pidfd: Option<libc::c_int>,
    running: Mutex<bool>,
}

impl ProcHandle {
    /// Must be called while the caller still holds the `Child`, so the PID
    /// cannot have been reaped and reused before the pidfd is opened.
    fn open(pid: u32) -> Self {
        let fd = unsafe { libc::syscall(SYS_PIDFD_OPEN, pid as libc::pid_t, 0u32) };
        Self { pid, pidfd: (fd >= 0).then_some(fd as libc::c_int), running: Mutex::new(true) }
    }

    fn signal_leader(&self, signal: i32) -> bool {
        match self.pidfd {
            Some(fd) => unsafe {
                libc::syscall(SYS_PIDFD_SEND_SIGNAL, fd, signal, std::ptr::null::<libc::c_void>(), 0u32) == 0
            },
            None => unsafe { libc::kill(self.pid as i32, signal) == 0 },
        }
    }

    /// Serialize signalling with reaping, so a PGID cannot be reused between
    /// the liveness check and the group signal.
    fn kill_tree(&self, signal: i32, timed_out: Option<&std::sync::atomic::AtomicBool>) -> bool {
        let running = self.running.lock().unwrap();
        if !*running {
            return false;
        }
        if let Some(timed_out) = timed_out {
            timed_out.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        unsafe { libc::kill(-(self.pid as i32), signal) };
        self.signal_leader(signal)
    }

}

impl Drop for ProcHandle {
    fn drop(&mut self) {
        if let Some(fd) = self.pidfd {
            unsafe { libc::close(fd) };
        }
    }
}

/// Spawns the process and wires up reader threads that push events to `tx`.
fn spawn(spec: &ExecSpec, tx: SyncSender<Event>) -> Result<SpawnedCommand, String> {
    // A request can finish reading its body after DELETE removed the sandbox.
    // Keep teardown from sweeping/recycling the uid until spawn has completed.
    let deleted = spec.sandbox.as_ref().map(|sbx| sbx.deleted.lock().unwrap());
    if deleted.as_ref().is_some_and(|guard| **guard) {
        return Err("sandbox has been deleted".to_string());
    }
    let mut command = Command::new(&spec.argv[0]);
    command
        .args(&spec.argv[1..])
        .stdin(if spec.stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    // Registered first, so it runs before the sandbox's own isolation hook.
    // Later hooks must not make IP socket calls: nobody answers the filter
    // until `attach()`, after exec, and spawn() would hang holding OWNED_PIDS.
    // With an allowlist it opens one descriptor (the command's seccomp
    // listener) in a table that is still a copy of the server's, which can
    // hold more than the sandbox's limits let a command open.
    let network = spec.network.as_ref().map(|network| network.prepare()).transpose()?;
    if let Some(network) = &network {
        unsafe { command.pre_exec(network.hook()) };
    }
    if let Some(sbx) = &spec.sandbox {
        // The host env may hold job secrets that must not leak into sandboxes.
        command.env_clear();
        for (k, v) in crate::sandboxes::base_env(sbx) {
            command.env(k, v);
        }
        command.uid(sbx.uid).gid(sbx.uid);
        unsafe { command.pre_exec(crate::sandboxes::pre_exec_isolation(sbx)) };
        command.current_dir(spec.cwd.as_deref().unwrap_or(&sbx.home));
    } else if let Some(cwd) = &spec.cwd {
        command.current_dir(cwd);
    }
    if let Some(user) = &spec.user {
        // Dedicated mode: the job's environment, but not the server's user, so
        // the command cannot reach the server (see `DedicatedUser`). Setting
        // the uid also drops the supplementary groups.
        command.uid(user.uid).gid(user.uid);
        command.envs(user.env.iter().map(|(k, v)| (k, v)));
        unsafe { command.pre_exec(crate::sandboxes::no_new_privs) };
    }
    command.envs(&spec.env);
    // The orphan reaper shares this lock: even an instantly exiting child is
    // registered before it can be mistaken for an orphan.
    let mut owned = OWNED_PIDS.lock().unwrap();
    let mut child = command.spawn().map_err(|e| format!("failed to spawn '{}': {e}", spec.argv[0]))?;
    owned.get_or_insert_with(Default::default).insert(child.id());
    let handle = Arc::new(ProcHandle::open(child.id()));
    drop(owned);
    // With an allowlist, the sandbox's supervisor now answers the command's
    // socket calls (see the network module), and those of whatever outlives
    // it. A command nobody answers for is not left running.
    if let Some(Err(e)) = network.map(|network| network.attach()) {
        unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
        let _ = child.wait();
        untrack_owned(child.id());
        return Err(e);
    }

    // Optional one-shot stdin payload: write it then drop the pipe (-> EOF).
    if let Some(input) = &spec.stdin {
        if let Some(mut pipe) = child.stdin.take() {
            let data = input.clone().into_bytes();
            std::thread::spawn(move || {
                let _ = pipe.write_all(&data);
            });
        }
    }

    let (output_done_tx, output_done) = mpsc::channel();
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    spawn_reader(stdout, tx.clone(), output_done_tx.clone(), Event::Stdout);
    spawn_reader(stderr, tx.clone(), output_done_tx, Event::Stderr);

    Ok(SpawnedCommand { child, handle, output_done })
}

fn spawn_reader(
    mut pipe: impl Read + Send + 'static,
    tx: SyncSender<Event>,
    done_tx: Sender<()>,
    make: fn(String) -> Event,
) {
    std::thread::spawn(move || {
        let mut buf = [0u8; 32 * 1024];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let data = String::from_utf8_lossy(&buf[..n]).into_owned();
                    if tx.send(make(data)).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = done_tx.send(());
    });
}

fn drain_output_readers(output_done: &Receiver<()>) {
    let deadline = Instant::now() + OUTPUT_DRAIN_TIMEOUT;
    for _ in 0..2 {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return;
        };
        if output_done.recv_timeout(remaining).is_err() {
            return;
        }
    }
}

/// Waits for the child (with optional timeout) and emits the final Exit event.
/// Runs on its own thread. The Exit event is emitted only after wait() returns
/// and stdout/stderr readers have drained, so foreground streams do not lose the
/// final output chunk when the process writes and exits immediately.
fn wait_and_report(
    mut command: SpawnedCommand,
    started_at: i64,
    timeout_secs: Option<f64>,
    tx: SyncSender<Event>,
) {
    let child = &mut command.child;
    let pid = child.id();
    let handle = Arc::clone(&command.handle);
    let timed_out = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Cancels the timeout watcher the moment the child exits. Sending on this is
    // what stops a `timeout=3600` command from leaving a thread asleep for an
    // hour after it finished in a millisecond.
    let (cancel_tx, cancel_rx) = mpsc::channel::<()>();
    if let Some(secs) = timeout_secs {
        let timed_out = Arc::clone(&timed_out);
        let handle = Arc::clone(&handle);
        let deadline = started_at + (secs * 1000.0) as i64;
        std::thread::spawn(move || {
            let remaining = Duration::from_millis((deadline - now_ms()).max(0) as u64);
            // Wait for the deadline *or* for the child to exit, whichever first.
            if matches!(cancel_rx.recv_timeout(remaining), Err(mpsc::RecvTimeoutError::Timeout)) {
                handle.kill_tree(libc::SIGKILL, Some(&timed_out));
            }
        });
    }

    // Wait without reaping first. Kill requests remain possible while the child
    // runs, and the mutex covers the point where its PID becomes reusable.
    loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::waitid(libc::P_PID, pid, &mut info, libc::WEXITED | libc::WNOWAIT) };
        if rc == 0 || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            break;
        }
    }
    let mut running = handle.running.lock().unwrap();
    let status = child.wait();
    *running = false;
    drop(running);
    // Whatever happens next, the watcher has no more work: the child is reaped,
    // so its PID is now free for reuse and must not be signalled.
    drop(cancel_tx);
    untrack_owned(pid);
    let info = match status {
        Ok(status) => ExitInfo {
            exit_code: status.code(),
            signal: status.signal(),
            timed_out: timed_out.load(std::sync::atomic::Ordering::SeqCst),
            duration_ms: now_ms() - started_at,
        },
        Err(_) => ExitInfo {
            exit_code: None,
            signal: None,
            timed_out: false,
            duration_ms: now_ms() - started_at,
        },
    };
    drain_output_readers(&command.output_done);
    let _ = tx.send(Event::Exit(info));
}

// ---------------------------------------------------------------------------
// Background process registry
// ---------------------------------------------------------------------------

pub struct ProcState {
    pub exit: Option<ExitInfo>,
}

pub struct Proc {
    /// Opaque, server-assigned handle (e.g. `p-3`) — the stable id the `/processes`
    /// API exposes, distinct from the OS `pid` (which the OS may later reuse).
    pub id: String,
    pub pid: u32,
    handle: Arc<ProcHandle>,
    pub tag: Option<String>,
    /// Original `cmd` value (string or argv array), echoed back by `/processes`.
    pub cmd_json: serde_json::Value,
    pub started_at_ms: i64,
    /// Owning sandbox id in host mode (None for dedicated-mode processes).
    pub sandbox_id: Option<String>,
    pub state: Mutex<ProcState>,
}

/// Guard marking an in-flight operation, so the idle watchdog does not shut the
/// job down underneath it.
///
/// A *foreground* command was invisible to the watchdog: it was never registered
/// in `ProcRegistry`, `running_count()` therefore returned 0, and
/// `last_activity_ms` was only stamped when a request *arrived* -- so a `run()`
/// lasting longer than the idle timeout, with no other traffic, killed its own
/// job mid-command. RAII rather than manual increments so no early return or
/// panic can leak the count.
pub struct ActiveOp<'a>(&'a ProcRegistry);

impl Drop for ActiveOp<'_> {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

#[derive(Default)]
pub struct ProcRegistry {
    procs: Mutex<Vec<Arc<Proc>>>,
    /// Monotonic source for opaque process ids.
    seq: std::sync::atomic::AtomicU64,
    /// Operations currently running that are not background processes.
    active: std::sync::atomic::AtomicUsize,
}

/// How many *finished* processes to keep per scope, so a long-lived sandbox that
/// starts thousands of short background commands does not grow the registry
/// without bound. Running processes are never dropped.
const MAX_FINISHED_PROCS: usize = 256;

impl ProcRegistry {
    fn insert(&self, proc: Arc<Proc>) {
        let mut procs = self.procs.lock().unwrap();
        procs.push(proc);
        // Oldest-first, so the newest exits stay visible to `/processes`.
        let finished: Vec<usize> = procs
            .iter()
            .enumerate()
            .filter(|(_, p)| p.state.lock().unwrap().exit.is_some())
            .map(|(i, _)| i)
            .collect();
        if finished.len() > MAX_FINISHED_PROCS {
            let drop_count = finished.len() - MAX_FINISHED_PROCS;
            let doomed: std::collections::HashSet<usize> = finished.into_iter().take(drop_count).collect();
            let mut index = 0;
            procs.retain(|_| {
                let keep = !doomed.contains(&index);
                index += 1;
                keep
            });
        }
    }

    /// Allocate a fresh opaque process id (e.g. `p-7`).
    pub fn alloc_id(&self) -> String {
        let n = self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!("p-{n}")
    }

    /// Remove the process with opaque `id` (optionally scoped to `sandbox_id` in host
    /// mode) and return it so the caller can signal it. `None` if no such process is
    /// owned here — which lets `DELETE /processes/{id}` stay idempotent.
    pub fn remove_by_id(&self, id: &str, sandbox_id: Option<&str>) -> Option<Arc<Proc>> {
        let mut procs = self.procs.lock().unwrap();
        let pos = procs
            .iter()
            .position(|p| p.id == id && (sandbox_id.is_none() || p.sandbox_id.as_deref() == sandbox_id))?;
        Some(procs.remove(pos))
    }

    /// Forget all processes owned by a sandbox (called when it is deleted) so the
    /// registry doesn't grow without bound across short-lived sandboxes.
    pub fn remove_for_sandbox(&self, sandbox_id: &str) {
        self.procs.lock().unwrap().retain(|p| p.sandbox_id.as_deref() != Some(sandbox_id));
    }

    /// Mark an operation in flight for as long as the returned guard lives.
    pub fn begin_op(&self) -> ActiveOp<'_> {
        self.active.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        ActiveOp(self)
    }

    /// Operations in flight right now (foreground commands, mostly).
    pub fn active_ops(&self) -> usize {
        self.active.load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn running_count(&self) -> usize {
        self.procs
            .lock()
            .unwrap()
            .iter()
            .filter(|p| p.state.lock().unwrap().exit.is_none())
            .count()
    }

    /// Number of still-running processes owned by `sandbox_id` (host-mode idle eviction
    /// must not evict a sandbox that still has work running).
    pub fn running_count_for(&self, sandbox_id: &str) -> usize {
        self.procs
            .lock()
            .unwrap()
            .iter()
            .filter(|p| p.sandbox_id.as_deref() == Some(sandbox_id) && p.state.lock().unwrap().exit.is_none())
            .count()
    }

    /// List background processes. In host mode pass `Some(sandbox_id)` to list only
    /// that sandbox's processes; pass `None` for the dedicated-mode global list.
    pub fn list_processes(&self, sandbox_id: Option<&str>) -> serde_json::Value {
        let procs = self.procs.lock().unwrap();
        serde_json::Value::Array(
            procs
                .iter()
                .filter(|p| sandbox_id.is_none() || p.sandbox_id.as_deref() == sandbox_id)
                .map(|p| {
                    let state = p.state.lock().unwrap();
                    serde_json::json!({
                        "id": p.id,
                        "pid": p.pid,
                        "cmd": p.cmd_json,
                        "tag": p.tag,
                        "started_at_ms": p.started_at_ms,
                        "running": state.exit.is_none(),
                        "exit_code": state.exit.and_then(|e| e.exit_code),
                    })
                })
                .collect(),
        )
    }
}

/// PIDs of commands we spawned and will `wait()` on ourselves.
///
/// The reaper below must not steal their exit status, so it peeks with
/// `WNOWAIT` and only reaps PIDs that are not in here.
static OWNED_PIDS: Mutex<Option<std::collections::HashSet<u32>>> = Mutex::new(None);

fn untrack_owned(pid: u32) {
    if let Some(set) = OWNED_PIDS.lock().unwrap().as_mut() {
        set.remove(&pid);
    }
}

/// Reap orphaned descendants, so they do not accumulate as zombies.
///
/// The server usually runs as PID 1 in its container, which makes it the
/// adoptive parent of every orphaned grandchild -- and it only ever waited on
/// its own `Child` handles, so anything re-parented to it stayed a zombie for
/// the life of the job. `PR_SET_CHILD_SUBREAPER` is belt and braces for the
/// case where we are not PID 1.
///
/// The delicate part is not stealing an exit status from `Child::wait()`, which
/// would turn a command's exit code into garbage. So this *peeks* first and only
/// reaps for real when the PID is not one we spawned.
///
/// The peek uses `waitid` with `WNOWAIT`, which leaves the child waitable.
/// `waitpid` cannot do this: `WNOWAIT` is a `waitid`-only flag, and passing it
/// to `waitpid` fails with `EINVAL` -- which silently turns the whole reaper
/// into a no-op, as the first version of this did.
///
/// `SIGCHLD` is not used: a handler that can be interrupted mid-`waitpid` is
/// harder to reason about than a thread polling a cheap syscall once a second.
pub fn spawn_orphan_reaper() {
    unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    std::thread::spawn(|| loop {
        // Bounded per tick so a burst cannot spin here forever.
        for _ in 0..256 {
            let owned = OWNED_PIDS.lock().unwrap();
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::waitid(libc::P_ALL, 0, &mut info, libc::WEXITED | libc::WNOHANG | libc::WNOWAIT)
            };
            if rc != 0 {
                break; // no children, or nothing exited
            }
            let pid = unsafe { info.si_pid() };
            if pid == 0 {
                break; // WNOHANG: nothing ready
            }
            if owned.as_ref().is_some_and(|set| set.contains(&(pid as u32))) {
                // Its own `wait()` will collect it; taking the status here would
                // lose the exit code the caller is waiting to report. Leave it
                // and come back next tick.
                break;
            }
            let mut status: libc::c_int = 0;
            if unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } <= 0 {
                break;
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    });
}

/// Drains the background process's output (not buffered — `/processes` doesn't expose
/// logs) and records the final exit status so the process list can report it.
fn pump_background(proc: Arc<Proc>, rx: Receiver<Event>) {
    std::thread::spawn(move || {
        for event in rx {
            if let Event::Exit(info) = event {
                proc.state.lock().unwrap().exit = Some(info);
                break;
            }
        }
    });
}

// ---------------------------------------------------------------------------
// HTTP handlers
// ---------------------------------------------------------------------------

/// Streams events from `rx` as NDJSON chunks until Exit, with keepalive pings.
fn stream_events(
    state: &Arc<State>,
    rx: &Receiver<Event>,
    resp: &mut ResponseWriter,
    sandbox: Option<&crate::sandboxes::SandboxEntry>,
) -> std::io::Result<()> {
    loop {
        // A running foreground command is activity on its sandbox too, so its idle
        // timer does not depend on the host-wide `active_ops` gate alone.
        if let Some(sandbox) = sandbox {
            sandbox.mark_active();
        }
        match rx.recv_timeout(PING_INTERVAL) {
            Ok(event) => {
                let is_exit = matches!(event, Event::Exit(_));
                resp.chunk(event.to_line().as_bytes())?;
                // Output is evidence of life. Stamping only on request arrival
                // meant a long, chatty command still looked idle.
                state.last_activity_ms.store(now_ms(), std::sync::atomic::Ordering::Relaxed);
                if is_exit {
                    return Ok(());
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                resp.chunk(PING_CHUNK)?;
            }
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        }
    }
}

pub fn handle_exec(
    state: &Arc<State>,
    request: &mut Request,
    reader: &mut BufReader<TcpStream>,
    resp: &mut ResponseWriter,
    sandbox: Option<Arc<crate::sandboxes::SandboxEntry>>,
) -> std::io::Result<()> {
    let body = read_body(request, reader, 16 * 1024 * 1024)?;
    let json: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return resp.error(400, &format!("invalid JSON body: {e}")),
    };
    let mut spec = match ExecSpec::from_json(&json) {
        Ok(s) => s,
        Err(e) => return resp.error(400, &e),
    };
    spec.network = sandbox.as_ref().map_or_else(|| state.network.clone(), |s| s.network.clone());
    spec.user = state.user.clone();
    spec.sandbox = sandbox.clone();

    if spec.background {
        return match start_background(state, &spec) {
            // `id` is the only identifier `DELETE /processes/{id}` accepts, so
            // omitting it made a process started this way unstoppable through
            // the documented protocol.
            Ok(proc) => resp.json(
                200,
                &serde_json::json!({"id": proc.id, "pid": proc.pid, "tag": proc.tag}),
            ),
            Err(e) => resp.error(400, &e),
        };
    }

    let (tx, rx) = mpsc::sync_channel::<Event>(OUTPUT_QUEUE_CHUNKS);
    let started_at = now_ms();
    let command = match spawn(&spec, tx.clone()) {
        Ok(command) => command,
        Err(e) => return resp.error(400, &e),
    };
    let pid = command.child.id();
    // Held until this handler returns, so the idle watchdog counts a running
    // foreground command as activity instead of shutting the job down under it.
    let _op = state.procs.begin_op();
    wait_detached(command, started_at, spec.timeout_secs, tx);
    resp.start_stream(200, "application/x-ndjson")?;
    resp.chunk(format!("{}\n", serde_json::json!({"event": "start", "pid": pid})).as_bytes())?;
    stream_foreground(state, &rx, resp, sandbox.as_deref())
}

/// Streams a foreground command, then counts its end as activity on its sandbox.
/// In host mode the sandbox's idle timer was only reset when a request arrived, so
/// a `run()` longer than the sandbox idle timeout left it looking idle, the watchdog
/// evicted it as soon as no foreground command was left on the host, and the
/// client's next call failed with 403. Marking it here, before the caller's op
/// guard drops, gives the client a full idle window for its next request.
fn stream_foreground(
    state: &Arc<State>,
    rx: &Receiver<Event>,
    resp: &mut ResponseWriter,
    sandbox: Option<&crate::sandboxes::SandboxEntry>,
) -> std::io::Result<()> {
    let streamed = stream_events(state, rx, resp, sandbox);
    if let Some(sandbox) = sandbox {
        sandbox.mark_active();
    }
    streamed
}

/// Spawn `spec` as a background process, register it, and return the registry entry.
/// Shared by `POST /exec {background:true}` and the `POST /processes` REST route.
fn start_background(state: &Arc<State>, spec: &ExecSpec) -> Result<Arc<Proc>, String> {
    let (tx, rx) = mpsc::sync_channel::<Event>(OUTPUT_QUEUE_CHUNKS);
    let started_at = now_ms();
    let command = spawn(spec, tx.clone())?;
    let proc = Arc::new(Proc {
        id: state.procs.alloc_id(),
        pid: command.child.id(),
        handle: Arc::clone(&command.handle),
        tag: spec.tag.clone(),
        cmd_json: spec.cmd_json.clone(),
        started_at_ms: started_at,
        sandbox_id: spec.sandbox.as_ref().map(|s| s.id.clone()),
        state: Mutex::new(ProcState { exit: None }),
    });
    state.procs.insert(Arc::clone(&proc));
    pump_background(Arc::clone(&proc), rx);
    wait_detached(command, started_at, spec.timeout_secs, tx);
    Ok(proc)
}

/// `POST /processes` — start a background process and return its opaque `id`, `pid`
/// and `cmd`. Body is the same shape as `/exec` (`background` is implied).
pub fn handle_process_start(
    state: &Arc<State>,
    request: &mut Request,
    reader: &mut BufReader<TcpStream>,
    resp: &mut ResponseWriter,
    sandbox: Option<Arc<crate::sandboxes::SandboxEntry>>,
) -> std::io::Result<()> {
    let body = read_body(request, reader, 16 * 1024 * 1024)?;
    let json: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return resp.error(400, &format!("invalid JSON body: {e}")),
    };
    let mut spec = match ExecSpec::from_json(&json) {
        Ok(s) => s,
        Err(e) => return resp.error(400, &e),
    };
    spec.background = true;
    spec.network = sandbox.as_ref().map_or_else(|| state.network.clone(), |s| s.network.clone());
    spec.user = state.user.clone();
    spec.sandbox = sandbox;
    match start_background(state, &spec) {
        Ok(proc) => resp.json(
            200,
            &serde_json::json!({"id": proc.id, "pid": proc.pid, "cmd": proc.cmd_json, "tag": proc.tag}),
        ),
        Err(e) => resp.error(400, &e),
    }
}

/// Whether `id` has the shape of a server-assigned process id (`p-<n>`).
///
/// A bare number is almost certainly an OS pid, which this route has never
/// accepted. Saying so beats treating it as an unknown id, because the two
/// answers used to be indistinguishable: a client sending a pid got `200` and
/// concluded the process was stopped.
fn is_opaque_process_id(id: &str) -> bool {
    id.strip_prefix("p-").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// `DELETE /processes/{id}` — terminate a background process by its opaque id and
/// forget it.
///
/// Still idempotent, but no longer indiscriminate: the reply distinguishes "I
/// killed it" from "there was nothing by that id", and a malformed id is an
/// error rather than a cheerful no-op.
pub fn handle_process_delete(
    state: &Arc<State>,
    id: &str,
    sandbox_id: Option<&str>,
    resp: &mut ResponseWriter,
) -> std::io::Result<()> {
    if !is_opaque_process_id(id) {
        return resp.error(
            400,
            &format!(
                "'{id}' is not a process id. Use the opaque `id` from the create response \
                 (e.g. 'p-3'), not the OS pid."
            ),
        );
    }
    let Some(proc) = state.procs.remove_by_id(id, sandbox_id) else {
        // Already reaped, already deleted, or never existed. Idempotent, but say
        // which so a caller can tell "stopped it" from "it was already gone".
        return resp.json(200, &serde_json::json!({"id": id, "killed": false}));
    };
    // Only signal while the process is still ours to signal: once it has
    // exited, its PID (and therefore its pgid) may belong to something else.
    let killed = proc.handle.kill_tree(libc::SIGKILL, None);
    resp.json(200, &serde_json::json!({"id": id, "killed": killed}))
}

fn wait_detached(
    command: SpawnedCommand,
    started_at: i64,
    timeout_secs: Option<f64>,
    tx: SyncSender<Event>,
) {
    std::thread::spawn(move || wait_and_report(command, started_at, timeout_secs, tx));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A foreground command must keep its pooled sandbox alive while it streams and
    /// leave a full idle window after it ends. The sandbox's idle timer used to be
    /// reset only by request arrivals, so a `run()` outlasting the idle timeout had
    /// its sandbox evicted at the end and the client's next call got a 403.
    #[test]
    fn a_foreground_command_keeps_its_sandbox_active() {
        use std::io::BufWriter;
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicI64, Ordering};

        let state = Arc::new(State {
            auth: crate::Auth::Required("host-management-token".to_string()),
            started_at_ms: now_ms(),
            last_activity_ms: AtomicI64::new(0),
            procs: ProcRegistry::default(),
            sandboxes: crate::sandboxes::SandboxRegistry::new(4, true),
            host_mode: true,
            network: None,
            user: None,
        });
        let sandbox = crate::sandboxes::SandboxEntry {
            id: "test".to_string(),
            uid: unsafe { libc::geteuid() },
            home: "/nonexistent".to_string(),
            created_at_ms: 0,
            env: HashMap::new(),
            max_procs: 16,
            max_mem_mb: 16,
            token: "sandbox-capability-token".to_string(),
            confinement: crate::sandboxes::Confinement::UidOnly,
            deleted: Mutex::new(false),
            network: None,
            last_activity_ms: AtomicI64::new(0), // last request long ago
            idle_timeout_ms: 1,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut writer = BufWriter::new(listener.accept().unwrap().0);
        let mut resp = ResponseWriter::new(&mut writer, false);
        resp.start_stream(200, "application/x-ndjson").unwrap();

        // The command ends a while after the stream starts: only marking at its end
        // (not just while it streams) leaves the timer at or after the exit.
        let (tx, rx) = mpsc::sync_channel::<Event>(4);
        let sender = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let exited_at = now_ms();
            tx.send(Event::Exit(ExitInfo { exit_code: Some(0), signal: None, timed_out: false, duration_ms: 50 }))
                .unwrap();
            exited_at
        });
        stream_foreground(&state, &rx, &mut resp, Some(&sandbox)).unwrap();
        let exited_at = sender.join().unwrap();

        assert!(sandbox.last_activity_ms.load(Ordering::Relaxed) >= exited_at);
    }

    /// The client sent an OS pid where the server expects its own opaque id, and
    /// the server answered 200 either way -- so a `kill()` that did nothing
    /// looked like a success. Rejecting the wrong shape is what makes that
    /// class of mistake loud instead of silent.
    #[test]
    fn only_server_assigned_ids_are_accepted() {
        for id in ["p-0", "p-1", "p-42", "p-9007199254740993"] {
            assert!(is_opaque_process_id(id), "{id} should be accepted");
        }
        for id in ["", "p-", "p", "0", "42", "9000", "-1", "p-1a", "p--1", "P-1", " p-1", "p-1 "] {
            assert!(!is_opaque_process_id(id), "{id:?} should be rejected");
        }
    }

    #[test]
    fn allocated_ids_have_the_accepted_shape() {
        let registry = ProcRegistry::default();
        for _ in 0..3 {
            let id = registry.alloc_id();
            assert!(is_opaque_process_id(&id), "allocated {id} but the route would reject it");
        }
    }

    #[test]
    fn ids_are_unique_and_scoped_lookup_does_not_cross_sandboxes() {
        let registry = ProcRegistry::default();
        let first = registry.alloc_id();
        let second = registry.alloc_id();
        assert_ne!(first, second);

        let proc = Arc::new(Proc {
            id: first.clone(),
            pid: 1,
            handle: Arc::new(ProcHandle { pid: 1, pidfd: None, running: Mutex::new(false) }),
            tag: None,
            cmd_json: serde_json::Value::Null,
            started_at_ms: 0,
            sandbox_id: Some("mine".to_string()),
            state: Mutex::new(ProcState { exit: None }),
        });
        registry.insert(Arc::clone(&proc));

        assert!(registry.remove_by_id(&first, Some("theirs")).is_none(), "a sibling reached it");
        assert!(registry.remove_by_id(&second, Some("mine")).is_none(), "an unknown id matched");
        assert!(registry.remove_by_id(&first, Some("mine")).is_some());
        assert!(registry.remove_by_id(&first, Some("mine")).is_none(), "removal is not idempotent");
    }
}
