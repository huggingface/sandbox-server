//! Per-sandbox network policy: no outbound access, or only an allowlist.
//!
//! Jobs give the container its network, and the container cannot drop it
//! (no `CAP_NET_ADMIN`, no namespaces). What the server *can* do is take the
//! network away from the commands it starts, and only from them: the server
//! keeps its own connection (it needs it to serve the API), mounted volumes are
//! provided by the platform outside the container, so they keep working.
//!
//! Two kernel mechanisms, both inherited by every descendant and impossible to
//! remove, even for root inside the sandbox:
//!
//! - A **seccomp filter** limits which sockets can exist. `AF_UNIX` and
//!   `AF_NETLINK` stay allowed (local IPC, interface queries). `AF_INET` and
//!   `AF_INET6` are allowed for TCP only, so UDP, ICMP, raw sockets, SCTP and
//!   every other family (packet, vsock, ...) are refused. It also refuses TCP
//!   Fast Open (a `sendto` that connects without calling `connect`), io_uring
//!   (it issues socket calls without going through seccomp), IP source routing
//!   (`IP_OPTIONS`, IPv6 routing headers: they send packets elsewhere than the
//!   checked destination), and the syscalls that let a process act through
//!   another one (`ptrace`, `process_vm_writev`, `pidfd_getfd`).
//! - A **Landlock** ruleset that handles `CONNECT_TCP` with no rule, so the
//!   sandbox cannot connect any TCP socket itself, loopback included. Binding
//!   and listening stay allowed, so the port proxy still reaches servers that
//!   run in a dedicated sandbox.
//!
//! With `"none"`, that is all. With an allowlist, the seccomp filter sends the
//! sandbox's IP `socket()`, `connect()` and `listen()` calls to the sandbox's
//! supervisor (`SECCOMP_RET_USER_NOTIF`): threads of the server itself, one set
//! per sandbox, that answer for every process of the sandbox for as long as
//! the sandbox exists (see "Connect supervisor" below). The supervisor
//! creates every IP socket the sandbox asks for and keeps a handle on it. On
//! `connect()`, it reads the destination, checks it against the allowlist and
//! connects its handle, which is the sandbox's own socket, to the address it
//! read. Changing the sandbox's memory after the check has no effect. A
//! `connect()` to a non-IP address (unix) is let through unchanged: the kernel
//! re-reads the address, but if it was swapped for an IP one, Landlock refuses it.
//!
//! Hostnames in the allowlist are resolved once, by the server, and pinned in
//! `/etc/hosts`, so the sandbox resolves them without DNS (it cannot send UDP)
//! and reaches exactly the addresses that were allowed.
//!
//! Implemented with raw syscalls to stay a zero-dependency static binary.

use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Most rules in one policy: allowlist entries as sent, and again once every
/// hostname has expanded to all of its addresses. The supervisor checks every
/// `connect()` of the sandbox against all of them, in the server.
const MAX_RULES: usize = 1024;
/// Largest `sockaddr` the supervisor reads from a sandbox (`sockaddr_storage`).
const MAX_SOCKADDR: usize = 128;
const HOSTS_FILE: &str = "/etc/hosts";
const HOSTS_MARKER: &str = "# sbx-server network allowlist";

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

/// One allowed destination: an address range and an optional port.
#[derive(Debug, Clone, PartialEq)]
struct Rule {
    addr: IpAddr,
    prefix: u8,
    port: Option<u16>,
}

impl Rule {
    fn matches(&self, ip: IpAddr, port: u16) -> bool {
        if self.port.is_some_and(|p| p != port) {
            return false;
        }
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => prefix_match(&net.octets(), &ip.octets(), self.prefix),
            (IpAddr::V6(net), IpAddr::V6(ip)) => prefix_match(&net.octets(), &ip.octets(), self.prefix),
            _ => false,
        }
    }
}

fn prefix_match(net: &[u8], ip: &[u8], prefix: u8) -> bool {
    let full = (prefix / 8) as usize;
    let rest = prefix % 8;
    if net[..full] != ip[..full] {
        return false;
    }
    rest == 0 || (net[full] ^ ip[full]) & (0xff << (8 - rest)) == 0
}

/// A network policy, as applied to every command a sandbox runs.
#[derive(Debug)]
pub struct Policy {
    /// Allowed TCP destinations. Empty means no outbound access at all.
    rules: Vec<Rule>,
    /// Hostnames from the allowlist and the addresses they resolved to.
    hosts: Vec<(String, Vec<IpAddr>)>,
    /// The value the client sent, echoed back so it can check it was applied.
    pub spec: serde_json::Value,
}

impl Policy {
    /// Parse a policy: `"none"`, or `{"allow": ["10.0.0.0/8", "1.2.3.4:443", "huggingface.co", ...]}`.
    ///
    /// Hostnames are resolved here, so a name that does not resolve is an
    /// error now rather than a sandbox that cannot reach it later.
    pub fn parse(value: &serde_json::Value) -> Result<Policy, String> {
        Self::parse_with(value, resolve)
    }

    fn parse_with(
        value: &serde_json::Value,
        resolve: fn(&str) -> Result<Vec<IpAddr>, String>,
    ) -> Result<Policy, String> {
        let entries = match value {
            serde_json::Value::String(s) if s == "none" => Vec::new(),
            serde_json::Value::Object(map) if map.len() == 1 && map.contains_key("allow") => {
                let Some(items) = map["allow"].as_array() else {
                    return Err("network.allow must be an array of strings".into());
                };
                if items.len() > MAX_RULES {
                    return Err(format!("network.allow has {} entries, max {MAX_RULES}", items.len()));
                }
                items
                    .iter()
                    .map(|v| v.as_str().map(str::to_string).ok_or("network.allow must be an array of strings"))
                    .collect::<Result<Vec<_>, _>>()?
            }
            _ => return Err("network must be \"none\" or {\"allow\": [...]}".into()),
        };
        let mut rules = Vec::new();
        let mut hosts = Vec::new();
        for entry in &entries {
            match parse_entry(entry)? {
                Target::Net(addr, prefix, port) => rules.push(Rule { addr, prefix, port }),
                Target::Host(name, port) => {
                    let ips = resolve(&name)?;
                    rules.extend(ips.iter().map(|&ip| Rule { addr: ip, prefix: full_prefix(ip), port }));
                    hosts.push((name, ips));
                }
            }
        }
        // Checked again once hostnames are resolved: a name that resolves to
        // many addresses is a clear error now, when the sandbox is created.
        if rules.len() > MAX_RULES {
            return Err(format!(
                "network.allow resolves to {} addresses, max {MAX_RULES}: use IP ranges, or fewer hostnames",
                rules.len()
            ));
        }
        Ok(Policy { rules, hosts, spec: value.clone() })
    }

    /// Whether a sandbox may connect to `ip:port`.
    pub fn allows(&self, ip: IpAddr, port: u16) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        self.rules.iter().any(|rule| rule.matches(ip, port))
    }

    /// Whether the sandbox's socket calls go through a connect supervisor
    /// (anything allowed at all).
    pub fn needs_supervisor(&self) -> bool {
        !self.rules.is_empty()
    }

    /// Pin the allowlisted hostnames in `/etc/hosts`, so the sandbox resolves
    /// them without DNS to the same addresses the allowlist holds.
    ///
    /// Best effort: an image whose `/etc/hosts` is read-only still enforces
    /// the allowlist, its sandboxes just have to connect by address.
    pub fn pin_hostnames(&self) {
        static LOCK: Mutex<()> = Mutex::new(());
        if self.hosts.is_empty() {
            return;
        }
        let _guard = LOCK.lock().unwrap();
        let existing = std::fs::read_to_string(HOSTS_FILE).unwrap_or_default();
        let known: BTreeSet<&str> = existing.lines().map(str::trim).collect();
        let mut missing = String::new();
        for (name, ips) in &self.hosts {
            for ip in ips {
                let line = format!("{ip}\t{name}");
                if !known.contains(line.as_str()) {
                    missing.push_str(&line);
                    missing.push('\n');
                }
            }
        }
        if missing.is_empty() {
            return;
        }
        let header = if existing.contains(HOSTS_MARKER) { String::new() } else { format!("{HOSTS_MARKER}\n") };
        let separator = if existing.is_empty() || existing.ends_with('\n') { "" } else { "\n" };
        let result = std::fs::OpenOptions::new()
            .append(true)
            .open(HOSTS_FILE)
            .and_then(|mut f| f.write_all(format!("{separator}{header}{missing}").as_bytes()));
        if let Err(e) = result {
            eprintln!("sbx-server: cannot pin allowlisted hostnames in {HOSTS_FILE}: {e}");
        }
    }
}

enum Target {
    Net(IpAddr, u8, Option<u16>),
    Host(String, Option<u16>),
}

fn full_prefix(ip: IpAddr) -> u8 {
    if ip.is_ipv4() {
        32
    } else {
        128
    }
}

/// Parse one allowlist entry: `IP`, `IP/PREFIX`, `IP:PORT`, `[IPv6]:PORT`,
/// `HOST` or `HOST:PORT`. A bare IPv6 address takes no port (wrap it in brackets).
fn parse_entry(entry: &str) -> Result<Target, String> {
    let invalid = |why: &str| format!("invalid network.allow entry {entry:?}: {why}");
    let (host, port) = if let Some(rest) = entry.strip_prefix('[') {
        let (inner, after) = rest.split_once(']').ok_or_else(|| invalid("missing ']'"))?;
        match after {
            "" => (inner, None),
            _ => (inner, Some(after.strip_prefix(':').ok_or_else(|| invalid("expected ':PORT' after ']'"))?)),
        }
    } else if entry.matches(':').count() > 1 {
        (entry, None) // bare IPv6
    } else {
        match entry.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (entry, None),
        }
    };
    let port = match port {
        None => None,
        Some(p) => match p.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => return Err(invalid("port must be 1-65535")),
        },
    };
    if let Some((ip, prefix)) = host.split_once('/') {
        let ip: IpAddr = ip.parse().map_err(|_| invalid("a range must be IP/PREFIX"))?;
        let prefix: u8 = prefix.parse().map_err(|_| invalid("bad prefix length"))?;
        if prefix > full_prefix(ip) {
            return Err(invalid("prefix length too long"));
        }
        return Ok(Target::Net(ip, prefix, port));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(Target::Net(ip, full_prefix(ip), port));
    }
    let valid_host = !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
        });
    if !valid_host {
        return Err(invalid("not an IP, a range or a hostname"));
    }
    Ok(Target::Host(host.to_ascii_lowercase(), port))
}

fn resolve(host: &str) -> Result<Vec<IpAddr>, String> {
    let ips: BTreeSet<IpAddr> = (host, 0)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {host:?}: {e}"))?
        .map(|addr| addr.ip())
        .collect();
    if ips.is_empty() {
        return Err(format!("{host:?} resolved to no address"));
    }
    Ok(ips.into_iter().collect())
}

// ---------------------------------------------------------------------------
// Seccomp filter
// ---------------------------------------------------------------------------

const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

const RET_ALLOW: u32 = 0x7fff_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const RET_USER_NOTIF: u32 = 0x7fc0_0000;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_ALU_AND_K: u16 = 0x54;
const BPF_JEQ_K: u16 = 0x15;
const BPF_JGE_K: u16 = 0x35;
const BPF_JSET_K: u16 = 0x45;
const BPF_RET_K: u16 = 0x06;

/// Offsets into `struct seccomp_data`.
const DATA_NR: u32 = 0;
const DATA_ARCH: u32 = 4;
fn data_arg(i: u32) -> u32 {
    16 + 8 * i // low 32 bits on little-endian; every argument we test is an int
}

const MSG_FASTOPEN: u32 = 0x2000_0000;

/// A jump target while assembling: the next instruction, or a named label.
#[derive(Clone, Copy)]
enum To {
    Next,
    L(&'static str),
}

/// A tiny BPF assembler with named labels, so the filter reads top to bottom.
#[derive(Default)]
struct Asm {
    code: Vec<(u16, u32, To, To)>,
    labels: Vec<(&'static str, usize)>,
}

impl Asm {
    fn stmt(&mut self, code: u16, k: u32) -> &mut Self {
        self.code.push((code, k, To::Next, To::Next));
        self
    }
    fn jump(&mut self, code: u16, k: u32, jt: To, jf: To) -> &mut Self {
        self.code.push((code, k, jt, jf));
        self
    }
    fn ret(&mut self, k: u32) -> &mut Self {
        self.stmt(BPF_RET_K, k)
    }
    fn label(&mut self, name: &'static str) -> &mut Self {
        self.labels.push((name, self.code.len()));
        self
    }
    fn assemble(&self) -> Vec<libc::sock_filter> {
        let offset = |at: usize, to: To| -> u8 {
            let target = match to {
                To::Next => at + 1,
                To::L(name) => self.labels.iter().find(|(n, _)| *n == name).expect("unknown label").1,
            };
            // BPF jumps are forward-only, relative and 8-bit.
            let distance = target.checked_sub(at + 1).expect("BPF cannot jump backwards");
            u8::try_from(distance).expect("BPF jump out of range")
        };
        self.code
            .iter()
            .enumerate()
            .map(|(i, &(code, k, jt, jf))| libc::sock_filter { code, jt: offset(i, jt), jf: offset(i, jf), k })
            .collect()
    }
}

fn errno(e: i32) -> u32 {
    RET_ERRNO | (e as u32 & 0xffff)
}

/// The filter installed in every command of a restricted sandbox.
///
/// With `supervised`, the IP sockets the sandbox creates, its `connect()` and
/// `listen()` calls go to the connect supervisor instead of the kernel.
fn build_filter(supervised: bool) -> Vec<libc::sock_filter> {
    use To::*;
    let nr = |n: libc::c_long| n as u32;
    let mut a = Asm::default();
    // Only native x86_64 syscalls: the i386 entry point has `socketcall`, which
    // multiplexes every socket call behind one number, and x32 has its own table.
    a.stmt(BPF_LD_W_ABS, DATA_ARCH)
        .jump(BPF_JEQ_K, AUDIT_ARCH_X86_64, Next, L("deny"))
        .stmt(BPF_LD_W_ABS, DATA_NR)
        .jump(BPF_JGE_K, X32_SYSCALL_BIT, L("deny"), Next)
        .jump(BPF_JEQ_K, nr(libc::SYS_socket), L("socket"), Next)
        .jump(BPF_JEQ_K, nr(libc::SYS_socketpair), L("socketpair"), Next)
        .jump(BPF_JEQ_K, nr(libc::SYS_connect), L("supervised"), Next)
        .jump(BPF_JEQ_K, nr(libc::SYS_listen), L("supervised"), Next)
        .jump(BPF_JEQ_K, nr(libc::SYS_sendto), L("arg3_flags"), Next)
        .jump(BPF_JEQ_K, nr(libc::SYS_sendmmsg), L("arg3_flags"), Next)
        .jump(BPF_JEQ_K, nr(libc::SYS_sendmsg), L("arg2_flags"), Next)
        .jump(BPF_JEQ_K, nr(libc::SYS_setsockopt), L("setsockopt"), Next)
        .jump(BPF_JEQ_K, nr(libc::SYS_io_uring_setup), L("enosys"), Next)
        .jump(BPF_JEQ_K, nr(libc::SYS_ptrace), L("deny"), Next)
        .jump(BPF_JEQ_K, nr(libc::SYS_process_vm_writev), L("deny"), Next)
        .jump(BPF_JEQ_K, nr(libc::SYS_pidfd_getfd), L("deny"), L("allow"));

    // socket(domain, type, protocol): local families, or TCP over IPv4/IPv6.
    a.label("socket")
        .stmt(BPF_LD_W_ABS, data_arg(0))
        .jump(BPF_JEQ_K, libc::AF_UNIX as u32, L("allow"), Next)
        .jump(BPF_JEQ_K, libc::AF_NETLINK as u32, L("allow"), Next)
        .jump(BPF_JEQ_K, libc::AF_INET as u32, L("inet"), Next)
        .jump(BPF_JEQ_K, libc::AF_INET6 as u32, L("inet"), L("eacces"))
        .label("inet")
        .stmt(BPF_LD_W_ABS, data_arg(1))
        .stmt(BPF_ALU_AND_K, 0xf) // strip SOCK_NONBLOCK / SOCK_CLOEXEC
        .jump(BPF_JEQ_K, libc::SOCK_STREAM as u32, Next, L("eacces"))
        .stmt(BPF_LD_W_ABS, data_arg(2))
        .jump(BPF_JEQ_K, 0, L("supervised"), Next)
        .jump(BPF_JEQ_K, libc::IPPROTO_TCP as u32, L("supervised"), L("eacces"));

    a.label("socketpair").stmt(BPF_LD_W_ABS, data_arg(0)).jump(
        BPF_JEQ_K,
        libc::AF_UNIX as u32,
        L("allow"),
        L("eacces"),
    );

    // setsockopt(fd, level, optname, ...): source routing (IPv4 LSRR/SSRR
    // options, IPv6 routing headers) sends the packets of a connection to
    // another host than the destination the supervisor checked.
    a.label("setsockopt")
        .stmt(BPF_LD_W_ABS, data_arg(1))
        .jump(BPF_JEQ_K, libc::IPPROTO_IP as u32, L("ip_opt"), Next)
        .jump(BPF_JEQ_K, libc::IPPROTO_IPV6 as u32, L("ipv6_opt"), L("allow"))
        .label("ip_opt")
        .stmt(BPF_LD_W_ABS, data_arg(2))
        .jump(BPF_JEQ_K, libc::IP_OPTIONS as u32, L("deny"), L("allow"))
        .label("ipv6_opt")
        .stmt(BPF_LD_W_ABS, data_arg(2))
        .jump(BPF_JEQ_K, libc::IPV6_RTHDR as u32, L("deny"), Next)
        .jump(BPF_JEQ_K, libc::IPV6_2292RTHDR as u32, L("deny"), Next)
        // Sets sticky options from cmsgs, a routing header included.
        .jump(BPF_JEQ_K, libc::IPV6_2292PKTOPTIONS as u32, L("deny"), L("allow"));

    // Without an allowlist, Landlock alone refuses every TCP connect.
    a.label("supervised").ret(if supervised { RET_USER_NOTIF } else { RET_ALLOW });

    // TCP Fast Open connects from sendto/sendmsg, without the connect() hook.
    a.label("arg3_flags").stmt(BPF_LD_W_ABS, data_arg(3)).jump(BPF_JSET_K, MSG_FASTOPEN, L("eacces"), L("allow"));
    a.label("arg2_flags").stmt(BPF_LD_W_ABS, data_arg(2)).jump(BPF_JSET_K, MSG_FASTOPEN, L("eacces"), L("allow"));

    // BPF only jumps forward, so every verdict sits at the end.
    a.label("allow").ret(RET_ALLOW);
    a.label("eacces").ret(errno(libc::EACCES));
    a.label("enosys").ret(errno(libc::ENOSYS));
    a.label("deny").ret(errno(libc::EPERM));
    a.assemble()
}

// ---------------------------------------------------------------------------
// Applying a policy to a spawned command
// ---------------------------------------------------------------------------

const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
const SECCOMP_FILTER_FLAG_NEW_LISTENER: libc::c_ulong = 1 << 3;

/// A policy as enforced on one sandbox: the policy and, with an allowlist, the
/// supervisor that answers the socket calls of every process of that sandbox.
///
/// One per sandbox (one for the server in dedicated mode), never shared:
/// sandboxes created with the same policy each get a supervisor of their own.
pub struct Network {
    pub policy: Arc<Policy>,
    supervisor: Option<Supervisor>,
    /// With a supervisor: the descriptor limit its commands start with (see `NOFILE_BEFORE`).
    nofile: Option<libc::rlimit>,
}

impl Network {
    /// Start enforcing `policy` on one sandbox. `uid` is the uid its commands
    /// run as (the sandbox's in host mode, the `DedicatedUser`'s in dedicated
    /// mode), None when they run as the server's own user.
    /// `sandboxes` is how many sandboxes the server may hold (see `fd_share`).
    pub fn new(policy: Arc<Policy>, uid: Option<u32>, sandboxes: usize) -> Result<Network, String> {
        if !policy.needs_supervisor() {
            return Ok(Network { policy, supervisor: None, nofile: None });
        }
        let max_fds = fd_share(sandboxes);
        static WARNED: AtomicBool = AtomicBool::new(false);
        if max_fds < LOW_FD_SHARE && !WARNED.swap(true, Ordering::Relaxed) {
            eprintln!(
                "sbx-server: network: `ulimit -n` leaves each sandbox with an allowlist {max_fds} commands with a \
                 running process and {max_fds} unconnected sockets at a time; raise the server's hard limit for more"
            );
        }
        let mut network = Self::supervised(policy, uid, max_fds)?;
        network.nofile = NOFILE_BEFORE.get().copied();
        Ok(network)
    }

    /// A sandbox with a supervisor that may take `max_fds` of the server's descriptors.
    fn supervised(policy: Arc<Policy>, uid: Option<u32>, max_fds: usize) -> Result<Network, String> {
        let supervisor = Supervisor::start(Arc::clone(&policy), uid, max_fds)?;
        Ok(Network { policy, supervisor: Some(supervisor), nofile: None })
    }

    /// What one command needs to run under the policy. Spawn the command with
    /// `Prepared::hook`, then call `Prepared::attach`.
    ///
    /// With an allowlist, this takes the command's place in the supervisor
    /// first: a command the supervisor has no room for is refused here, before
    /// it runs anything.
    pub fn prepare(&self) -> Result<Prepared, String> {
        let landlock_fd = crate::landlock::connect_ruleset().map_err(|e| format!("cannot restrict network: {e}"))?;
        let supervised = match &self.supervisor {
            Some(supervisor) => {
                let place = supervisor.shared.reserve()?;
                let mut fds = [0; 2];
                if unsafe {
                    libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr())
                } != 0
                {
                    return Err(format!("socketpair: {}", std::io::Error::last_os_error()));
                }
                let (server_end, child_end) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
                Some((place, server_end, child_end))
            }
            None => None,
        };
        // One value decides both: a filter that notifies always has a listener.
        Ok(Prepared { filter: build_filter(supervised.is_some()), landlock_fd, supervised, nofile: self.nofile })
    }

    /// Stop the supervisor, once the sandbox is deleted and its processes are
    /// killed. A process that survived can no longer create or connect a
    /// socket (ENOSYS): the kernel fails the calls nobody listens to.
    pub fn shutdown(&self) {
        if let Some(supervisor) = &self.supervisor {
            supervisor.shutdown();
        }
    }
}

/// Everything the exec child needs, prepared before `fork` (the child must not allocate).
pub struct Prepared {
    filter: Vec<libc::sock_filter>,
    landlock_fd: RawFd,
    /// Only with an allowlist: the command's place in the sandbox's
    /// supervisor, and the socket pair that hands it the command's seccomp
    /// listener (server end, child end).
    supervised: Option<(Reservation, OwnedFd, OwnedFd)>,
    nofile: Option<libc::rlimit>,
}

impl Prepared {
    /// The pre-exec hook: confine the child, then (with an allowlist) send the
    /// seccomp listener to the server. Runs between fork and exec, so it only
    /// makes syscalls on memory prepared beforehand. It must run before
    /// anything lowers the child's descriptor limit (see `exec::spawn`).
    pub fn hook(&self) -> impl FnMut() -> std::io::Result<()> + Send + Sync + 'static {
        let filter = self.filter.clone();
        let landlock_fd = self.landlock_fd;
        let child_end = self.supervised.as_ref().map(|(_, _, child)| child.as_raw_fd());
        let nofile = self.nofile;
        move || unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            crate::landlock::restrict_self(landlock_fd)?;
            let prog = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_ptr() as *mut _ };
            let flags = if child_end.is_some() { SECCOMP_FILTER_FLAG_NEW_LISTENER } else { 0 };
            let listener = libc::syscall(libc::SYS_seccomp, SECCOMP_SET_MODE_FILTER, flags, &prog);
            if listener < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(sock) = child_end {
                // The command must not keep the listener: whoever holds it
                // answers the calls. A failure here fails the spawn.
                let sent = send_fd(sock, listener as RawFd);
                libc::close(listener as RawFd);
                sent?;
            }
            // Last: until exec, the descriptor table is a copy of the server's,
            // and the listener above had to fit under the server's limit.
            if let Some(limit) = nofile {
                libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
            }
            Ok(())
        }
    }

    /// After a successful spawn: receive the command's listener and hand it to
    /// the sandbox's supervisor (only with an allowlist).
    ///
    /// The command's socket calls wait in the kernel until then, so nothing is
    /// lost in between. On an error the caller must kill the command: nobody
    /// would answer its calls.
    pub fn attach(self) -> Result<(), String> {
        let Some((place, server_end, child_end)) = self.supervised else {
            return Ok(());
        };
        drop(child_end);
        let listener = recv_fd(server_end.as_raw_fd()).map_err(|e| format!("no seccomp listener from child: {e}"))?;
        place.register(listener)
    }
}

/// Send `fd` over a unix socket. Async-signal-safe: no allocation.
unsafe fn send_fd(sock: RawFd, fd: RawFd) -> std::io::Result<()> {
    #[repr(C, align(8))]
    struct Cmsg([u8; 32]);
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
    let mut buf = Cmsg([0; 32]);
    let mut msg: libc::msghdr = std::mem::zeroed();
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = buf.0.as_mut_ptr().cast();
    msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as _;
    let cmsg = libc::CMSG_FIRSTHDR(&msg);
    (*cmsg).cmsg_level = libc::SOL_SOCKET;
    (*cmsg).cmsg_type = libc::SCM_RIGHTS;
    (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
    std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), fd);
    if libc::sendmsg(sock, &msg, 0) < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn recv_fd(sock: RawFd) -> std::io::Result<OwnedFd> {
    #[repr(C, align(8))]
    struct Cmsg([u8; 32]);
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
    let mut buf = Cmsg([0; 32]);
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = buf.0.as_mut_ptr().cast();
        msg.msg_controllen = buf.0.len() as _;
        // The child sent it before exec, and spawn only returns after exec.
        if libc::recvmsg(sock, &mut msg, libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() || (*cmsg).cmsg_level != libc::SOL_SOCKET || (*cmsg).cmsg_type != libc::SCM_RIGHTS {
            return Err(std::io::Error::other("message carried no descriptor"));
        }
        Ok(OwnedFd::from_raw_fd(std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>())))
    }
}

// ---------------------------------------------------------------------------
// Connect supervisor
// ---------------------------------------------------------------------------
//
// A seccomp filter is installed by a process on itself and inherited by its
// descendants, so there is no installing one "for the sandbox": with an
// allowlist, every command the server starts installs the filter with a
// listener of its own, and hands that listener to the server before it runs
// anything, for the sandbox's supervisor. The supervisor is a few threads of the server,
// started with the sandbox and stopped when it is deleted (in dedicated mode:
// started and stopped with the server).
//
// - It answers for every process of the sandbox, whichever command started it
//   and however long it lives. A listener is served until the last process
//   that carries its filter exits (a `server &`, a `setsid` daemon, a tmux
//   server), then dropped. No process runs with the filter and nobody to
//   answer it: a command the supervisor has no room for is refused before it
//   is spawned, one whose listener cannot be handed over is killed before the
//   request returns, and until the hand-over its calls wait in the kernel.
// - It creates the sandbox's IP sockets and installs them as the result of
//   `socket()` (`SECCOMP_ADDFD_FLAG_SEND`), so it holds the same open file as
//   the sandbox. Connecting that handle connects the sandbox's socket: epoll
//   registrations, duplicated descriptors, socket options and EISCONN behave
//   as they do without a policy. (`pidfd_getfd` would avoid holding handles,
//   but the Jobs seccomp profile refuses it without CAP_SYS_PTRACE.) Handles
//   are per sandbox, so a socket created in one command connects in another.
// - The sandbox cannot stop it, because it is not in the sandbox. It has no
//   process of its own to signal, and it shares no process group with a
//   command: a timeout or a kill ends the command and nothing else. What
//   protects it is what protects the server: another uid (a pooled sandbox's,
//   or the `DedicatedUser`'s). A sandbox cannot signal the server (`kill -1`
//   included), trace it, change its limits or its scheduling, or open its
//   memory or its descriptors. A dedicated server that is not root shares its
//   uid with its commands, so the uid protects nothing: there the server is
//   out of reach because it is not dumpable (no /proc/<pid>/mem, no
//   descriptor taken without CAP_SYS_PTRACE; the filter refuses ptrace
//   itself) and, as pid 1 of its container, ignores the signals sent from
//   inside. Such a sandbox can still bring the whole server down (`prlimit`,
//   or a signal where the server is not pid 1). That ends the sandbox, it
//   does not open it: however the listeners end up
//   closed (a deleted sandbox, a server that exits or restarts), the kernel
//   fails the calls nobody answers with ENOSYS.
// - It reads the arguments of `connect()` from /proc/<pid>/mem. The kernel
//   allows that to the caller's own user, and under Yama to an ancestor of the
//   caller. The server is that ancestor: orphans re-parent to it (see
//   `exec::spawn_orphan_reaper`). The supervisor's threads take the uid and
//   gid its commands run as as *filesystem* ids, which is what the check
//   compares, and so they can read that sandbox. Without CAP_SYS_PTRACE (as
//   on Jobs), they can read no other: changing the filesystem uid drops the
//   filesystem capabilities, not CAP_SYS_PTRACE. Their real, effective and
//   saved ids stay the server's, which is what the kernel compares before it
//   lets a sandbox signal or inspect a thread.
// - What a sandbox can make it spend is the server's (the threads no longer
//   count against the sandbox's RLIMIT_NPROC, nor the descriptors against its
//   RLIMIT_NOFILE), so it is bounded per sandbox: two threads plus
//   `MAX_PENDING_CALLS`, `fd_share` descriptors for listeners and as many for
//   sockets. Each sandbox has its own supervisor, with its own threads and
//   its own bounds: one sandbox cannot use up what the server or another
//   sandbox needs, nor hold up the calls of another.

/// Socket calls of one sandbox answered at a time (one thread each); past it
/// they fail with EAGAIN.
const MAX_PENDING_CALLS: usize = 64;
/// Stack size of the threads that answer a call. A call only needs a few small
/// buffers, and the default 2 MiB per thread adds up over many sandboxes.
const WORKER_STACK: usize = 256 * 1024;
/// Most descriptors one supervisor takes in the server for listeners, and again for sockets.
const MAX_SUPERVISOR_FDS: usize = 16 * 1024;
/// A share of descriptors small enough to get in the way of ordinary programs
/// (said once in the server's log).
const LOW_FD_SHARE: usize = 256;
/// Connected sockets a supervisor remembers, to answer EISCONN; past it, EACCES.
const MAX_CONNECTED: usize = 16 * 1024;
/// Epoll key of the descriptor that wakes a supervisor up to stop it.
const WAKE_KEY: u64 = u64::MAX;

/// How many descriptors of the server one sandbox's supervisor may hold for
/// seccomp listeners (one per command that still has a running process), and
/// as many again for the sockets it holds until they connect.
///
/// These are the server's descriptors: without a share per sandbox, one
/// sandbox could take them all, and the server could no longer accept a
/// request or supervise another sandbox. With `sandboxes` on the host, all the
/// supervisors together hold at most half of the server's limit. (A call being
/// answered takes one more for the instant it reads its caller's memory: at
/// most `MAX_PENDING_CALLS` per sandbox, out of the other half.)
///
/// To have something to share, the server first raises its own limit as far as
/// it may (container runtimes often start a process at 1024 of 524288). Its
/// commands do not see that: see `NOFILE_BEFORE`.
fn fd_share(sandboxes: usize) -> usize {
    let mut limit = *NOFILE_BEFORE.get_or_init(|| {
        let mut limit = libc::rlimit { rlim_cur: 1024, rlim_max: 1024 };
        unsafe {
            libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit);
            libc::setrlimit(libc::RLIMIT_NOFILE, &libc::rlimit { rlim_cur: limit.rlim_max, ..limit });
        }
        limit
    });
    unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
    fd_share_of(limit.rlim_cur, sandboxes)
}

/// The server's descriptor limit before `fd_share` raised it. A command
/// inherits the server's limits, so the hook of a supervised command puts this
/// one back (in host mode, `sandboxes::pre_exec_isolation` then sets the
/// sandbox's own, as it does for every command).
static NOFILE_BEFORE: OnceLock<libc::rlimit> = OnceLock::new();

fn fd_share_of(server_limit: u64, sandboxes: usize) -> usize {
    (server_limit / 4 / sandboxes.max(1) as u64).clamp(1, MAX_SUPERVISOR_FDS as u64) as usize
}

/// The supervisor of one sandbox: see "Connect supervisor" above.
struct Supervisor {
    shared: Arc<Shared>,
    /// The dispatcher and the sweeper, until `shutdown` joins them.
    threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

/// What the threads of one supervisor share.
struct Shared {
    policy: Arc<Policy>,
    /// Watches every listener, and `wake`.
    epoll: OwnedFd,
    /// An eventfd, written to stop the dispatcher.
    wake: OwnedFd,
    stopped: AtomicBool,
    listeners: Mutex<Listeners>,
    sockets: Sockets,
    /// Calls being answered right now.
    pending: AtomicUsize,
    /// The `connect()` calls among them, by listener and call: see `abort_orphaned_connects`.
    connecting: Mutex<HashMap<(RawFd, u64), Connecting>>,
    /// The sandbox's share of the server's descriptors (`fd_share`).
    max_fds: usize,
    /// Whether the "cannot read connect() arguments" hint was logged: a
    /// sandbox must not be able to fill the server's log.
    warned: AtomicBool,
}

/// A `connect()` being made for a caller.
struct Connecting {
    listener: Arc<OwnedFd>,
    id: u64,
    sock: Arc<OwnedFd>,
    /// The caller was already gone at the last sweep.
    orphaned: bool,
}

/// The seccomp listener of every command that still has a running process, by epoll key.
#[derive(Default)]
struct Listeners {
    next_key: u64,
    by_key: HashMap<u64, Arc<OwnedFd>>,
    /// Commands being started: their listener is not here yet, its place is taken.
    starting: usize,
}

/// The place of one command among the listeners of its sandbox's supervisor,
/// held from before the command is spawned until its listener is registered.
struct Reservation(Arc<Shared>);

impl Drop for Reservation {
    fn drop(&mut self) {
        self.0.listeners.lock().unwrap().starting -= 1;
    }
}

impl Supervisor {
    fn start(policy: Arc<Policy>, uid: Option<u32>, max_fds: usize) -> Result<Supervisor, String> {
        let failed =
            |what: &str| format!("cannot start the network supervisor: {what}: {}", std::io::Error::last_os_error());
        let epoll = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epoll < 0 {
            return Err(failed("epoll"));
        }
        let epoll = unsafe { OwnedFd::from_raw_fd(epoll) };
        let wake = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if wake < 0 {
            return Err(failed("eventfd"));
        }
        let wake = unsafe { OwnedFd::from_raw_fd(wake) };
        let mut event = libc::epoll_event { events: libc::EPOLLIN as u32, u64: WAKE_KEY };
        if unsafe { libc::epoll_ctl(epoll.as_raw_fd(), libc::EPOLL_CTL_ADD, wake.as_raw_fd(), &mut event) } != 0 {
            return Err(failed("epoll"));
        }
        let shared = Arc::new(Shared {
            policy,
            epoll,
            wake,
            stopped: AtomicBool::new(false),
            listeners: Mutex::default(),
            sockets: Sockets::new(max_fds),
            pending: AtomicUsize::new(0),
            connecting: Mutex::default(),
            max_fds,
            warned: AtomicBool::new(false),
        });
        // The dispatcher takes the sandbox's filesystem ids first, and starts
        // every other thread of the supervisor itself: a thread starts with
        // the ids of the thread that created it.
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let dispatcher = std::thread::Builder::new().name("net-supervisor".into()).spawn({
            let shared = Arc::clone(&shared);
            move || {
                let sweeper = uid.map_or(Ok(()), take_fs_ids).and_then(|()| {
                    let shared = Arc::clone(&shared);
                    std::thread::Builder::new().name("net-sweeper".into()).spawn(move || sweep_loop(&shared))
                });
                let started = sweeper.is_ok();
                let _ = ready_tx.send(sweeper);
                if started {
                    dispatch(&shared);
                }
            }
        });
        let dispatcher = dispatcher.map_err(|e| format!("cannot start the network supervisor: {e}"))?;
        let sweeper = match ready_rx.recv() {
            Ok(Ok(sweeper)) => sweeper,
            Ok(Err(e)) => return Err(format!("cannot start the network supervisor: {e}")),
            Err(_) => return Err("cannot start the network supervisor".into()),
        };
        Ok(Supervisor { shared, threads: Mutex::new(vec![dispatcher, sweeper]) })
    }

    /// Stop answering and release every listener and socket. Returns once the
    /// supervisor's threads are gone (calls still being answered end on their
    /// own, as soon as they see that their caller is dead).
    fn shutdown(&self) {
        self.shared.stopped.store(true, Ordering::SeqCst);
        let one = 1u64.to_ne_bytes();
        unsafe { libc::write(self.shared.wake.as_raw_fd(), one.as_ptr().cast(), one.len()) };
        for thread in self.threads.lock().unwrap().drain(..) {
            thread.thread().unpark();
            let _ = thread.join();
        }
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Give the calling thread the sandbox's uid and gid as filesystem ids, so it
/// may read the memory and the descriptor table of that sandbox's processes
/// (and, without CAP_SYS_PTRACE, of no other sandbox: the fsuid change keeps it).
/// The dedicated file routes use it too (`DedicatedUser::take_fs_ids`).
///
/// Only the filesystem ids: with the server's real, effective and saved ids,
/// the thread stays out of reach of the sandbox's signals and of its ptrace.
/// The raw syscalls change the calling thread alone.
pub fn take_fs_ids(uid: u32) -> std::io::Result<()> {
    let id = uid as libc::c_long;
    unsafe {
        libc::syscall(libc::SYS_setfsgid, id);
        libc::syscall(libc::SYS_setfsuid, id);
        // Neither call reports an error: both return the previous id, so ask again.
        if libc::syscall(libc::SYS_setfsgid, id) != id || libc::syscall(libc::SYS_setfsuid, id) != id {
            return Err(std::io::Error::other(format!("cannot take the filesystem ids of uid {uid}")));
        }
        // Changing them resets the process's dumpable flag to the system
        // default (fs.suid_dumpable). The server is never dumpable (see main).
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SeccompData {
    nr: i32,
    arch: u32,
    instruction_pointer: u64,
    args: [u64; 6],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Notif {
    id: u64,
    pid: u32,
    flags: u32,
    data: SeccompData,
}

#[repr(C)]
struct NotifResp {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}

#[repr(C)]
struct NotifAddfd {
    id: u64,
    flags: u32,
    srcfd: u32,
    newfd: u32,
    newfd_flags: u32,
}

// _IOWR('!', 0, struct seccomp_notif), _IOWR('!', 1, struct seccomp_notif_resp),
// _IOW('!', 2, __u64), _IOW('!', 3, struct seccomp_notif_addfd)
const SECCOMP_IOCTL_NOTIF_RECV: u32 = 0xc050_2100;
const SECCOMP_IOCTL_NOTIF_SEND: u32 = 0xc018_2101;
const SECCOMP_IOCTL_NOTIF_ID_VALID: u32 = 0x4008_2102;
const SECCOMP_IOCTL_NOTIF_ADDFD: u32 = 0x4018_2103;
const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;
const SECCOMP_ADDFD_FLAG_SEND: u32 = 1 << 1;

/// How often handles on sockets nobody uses any more are dropped.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);
/// A socket younger than this is never taken for closed: it may not be in the
/// caller's descriptor table yet.
const SWEEP_GRACE: Duration = Duration::from_secs(2);

/// The supervisor's handles on the IP sockets of the sandbox, by inode.
///
/// Every IP socket the sandbox has was created here and handed over with
/// `SECCOMP_ADDFD_FLAG_SEND`, so the handle and the sandbox's descriptor are
/// the same open file: connecting the handle connects the sandbox's socket,
/// with its epoll registrations, duplicates and options. A handle is dropped
/// once it is not needed (connected, listening, or closed by the sandbox), so
/// the supervisor never keeps a socket alive that the sandbox closed for longer
/// than one sweep.
struct Sockets {
    /// Not connected yet: (handle, created at).
    open: Mutex<HashMap<u64, (Arc<OwnedFd>, Instant)>>,
    /// Connected and released; a new connect() on them is EISCONN.
    connected: Mutex<BTreeSet<u64>>,
    /// Most handles held at a time: they are descriptors of the server.
    max_open: usize,
}

impl Sockets {
    fn new(max_open: usize) -> Sockets {
        Sockets { open: Mutex::default(), connected: Mutex::default(), max_open }
    }

    /// Hold a socket the sandbox is about to receive. False when the sandbox
    /// already has as many unconnected sockets as the supervisor may hold.
    fn hold(&self, inode: u64, sock: OwnedFd) -> bool {
        self.connected.lock().unwrap().remove(&inode);
        let mut open = self.open.lock().unwrap();
        if open.len() >= self.max_open {
            return false;
        }
        open.insert(inode, (Arc::new(sock), Instant::now()));
        true
    }

    /// The handle itself, not a duplicate: a call being answered takes no
    /// descriptor of the server.
    fn handle(&self, inode: u64) -> Option<Arc<OwnedFd>> {
        self.open.lock().unwrap().get(&inode).map(|(fd, _)| Arc::clone(fd))
    }

    fn release(&self, inode: u64, connected: bool) {
        self.open.lock().unwrap().remove(&inode);
        if connected {
            let mut known = self.connected.lock().unwrap();
            if known.len() < MAX_CONNECTED {
                known.insert(inode);
            }
        }
    }

    /// Drop the handles that are no longer needed.
    fn sweep(&self) {
        let now = Instant::now();
        let candidates: Vec<u64> = {
            let mut open = self.open.lock().unwrap();
            let mut connected = self.connected.lock().unwrap();
            if open.is_empty() && connected.is_empty() {
                return;
            }
            // Sockets whose non-blocking connect() completed: seen on the
            // handle itself, so released whatever their age.
            open.retain(|&inode, (fd, _)| {
                let done = is_connected(fd.as_raw_fd());
                if done && connected.len() < MAX_CONNECTED {
                    connected.insert(inode);
                }
                !done
            });
            open.iter().filter(|(_, (_, at))| now - *at >= SWEEP_GRACE).map(|(&inode, _)| inode).collect()
        };
        // Sockets the sandbox closed: nobody has them any more.
        let in_use = sandbox_socket_inodes();
        let mut open = self.open.lock().unwrap();
        for inode in candidates {
            if !in_use.contains(&inode) {
                open.remove(&inode);
            }
        }
        self.connected.lock().unwrap().retain(|inode| in_use.contains(inode));
    }

    fn clear(&self) {
        self.open.lock().unwrap().clear();
        self.connected.lock().unwrap().clear();
    }
}

fn is_connected(fd: RawFd) -> bool {
    let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    unsafe { libc::getpeername(fd, (&mut addr as *mut libc::sockaddr_storage).cast(), &mut len) == 0 }
}

/// Inodes of every socket in the descriptor table of a process the calling
/// thread may inspect, other than the server: the sandbox's processes.
fn sandbox_socket_inodes() -> BTreeSet<u64> {
    let me = std::process::id().to_string();
    let mut inodes = BTreeSet::new();
    let Ok(procs) = std::fs::read_dir("/proc") else { return inodes };
    for proc in procs.flatten() {
        let name = proc.file_name();
        let Some(pid) = name.to_str().filter(|n| n.bytes().all(|b| b.is_ascii_digit()) && *n != me) else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for fd in fds.flatten() {
            if let Some(inode) = std::fs::read_link(fd.path()).ok().and_then(|link| socket_inode_of(&link)) {
                inodes.insert(inode);
            }
        }
    }
    inodes
}

/// `socket:[12345]` -> 12345.
fn socket_inode_of(link: &std::path::Path) -> Option<u64> {
    link.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

/// The sweeper thread of one supervisor.
fn sweep_loop(shared: &Shared) {
    let mut pause = SWEEP_INTERVAL;
    while !shared.stopped.load(Ordering::SeqCst) {
        std::thread::park_timeout(pause);
        if shared.stopped.load(Ordering::SeqCst) {
            break;
        }
        let started = Instant::now();
        shared.abort_orphaned_connects();
        shared.sockets.sweep();
        // A sweep reads every descriptor of the sandbox's processes, on the
        // server's time: however many the sandbox opens, sweeping stays a
        // small part of what this thread does.
        pause = SWEEP_INTERVAL.max(started.elapsed() * 4);
    }
}

impl Reservation {
    /// Start answering the calls of the command, made through `listener`.
    fn register(self, listener: OwnedFd) -> Result<(), String> {
        let shared = &self.0;
        let mut listeners = shared.listeners.lock().unwrap();
        if shared.stopped.load(Ordering::SeqCst) {
            return Err("the sandbox's network supervisor is stopped".into());
        }
        let key = listeners.next_key;
        let mut event = libc::epoll_event { events: libc::EPOLLIN as u32, u64: key };
        if unsafe { libc::epoll_ctl(shared.epoll.as_raw_fd(), libc::EPOLL_CTL_ADD, listener.as_raw_fd(), &mut event) }
            != 0
        {
            return Err(format!("cannot supervise the command: {}", std::io::Error::last_os_error()));
        }
        listeners.next_key += 1;
        listeners.by_key.insert(key, Arc::new(listener));
        Ok(())
    }
}

impl Shared {
    /// Take the place of the listener of a command that is about to start.
    ///
    /// A listener is a descriptor of the server, held for as long as a process
    /// of the command runs, so a sandbox has a bounded number of them. Asked
    /// before the command is spawned: past the bound it is refused, rather
    /// than started and then killed.
    fn reserve(self: &Arc<Self>) -> Result<Reservation, String> {
        let mut listeners = self.listeners.lock().unwrap();
        if self.stopped.load(Ordering::SeqCst) {
            return Err("the sandbox's network supervisor is stopped".into());
        }
        if listeners.by_key.len() + listeners.starting >= self.max_fds {
            return Err(format!(
                "too many commands of this sandbox still have a running process under its network allowlist (max {})",
                self.max_fds
            ));
        }
        listeners.starting += 1;
        Ok(Reservation(Arc::clone(self)))
    }

    /// End the `connect()` calls that nobody waits for any more.
    ///
    /// A thread that connects for a caller never blocks in `connect()`: it
    /// makes the socket non-blocking first, and gives up within 100 ms of its
    /// caller's death. But the socket is the sandbox's too, and the sandbox can
    /// clear O_NONBLOCK between our `fcntl` and our `connect()`. The thread then
    /// blocks for as long as the kernel retries, which the sandbox also sets
    /// (TCP_SYNCNT: hours), holding one of the sandbox's `MAX_PENDING_CALLS`.
    /// So a connect whose caller was already gone one sweep ago is cut short by
    /// shutting its socket down, and all of them are when the supervisor stops:
    /// no thread of the server outlives a sandbox. Returns how many connects
    /// are still being made.
    fn abort_orphaned_connects(&self) -> usize {
        let stopped = self.stopped.load(Ordering::SeqCst);
        let mut connecting = self.connecting.lock().unwrap();
        for connect in connecting.values_mut() {
            if !stopped && still_pending(&connect.listener, connect.id) {
                continue;
            }
            if stopped || connect.orphaned {
                unsafe { libc::shutdown(connect.sock.as_raw_fd(), libc::SHUT_RDWR) };
            }
            connect.orphaned = true;
        }
        connecting.len()
    }

    /// Stop watching a listener. It closes once no call made through it is being answered.
    fn forget(&self, key: u64) {
        if let Some(listener) = self.listeners.lock().unwrap().by_key.remove(&key) {
            unsafe {
                libc::epoll_ctl(self.epoll.as_raw_fd(), libc::EPOLL_CTL_DEL, listener.as_raw_fd(), std::ptr::null_mut())
            };
        }
    }
}

/// The dispatcher thread of one supervisor: receive the calls of every process
/// of the sandbox, until the supervisor is stopped.
fn dispatch(shared: &Arc<Shared>) {
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
    while !shared.stopped.load(Ordering::SeqCst) {
        let ready = unsafe { libc::epoll_wait(shared.epoll.as_raw_fd(), events.as_mut_ptr(), events.len() as i32, -1) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            eprintln!("sbx-server: network supervisor stopped: {error}");
            break;
        }
        for event in &events[..ready as usize] {
            let (key, state) = (event.u64, event.events);
            // `wake` is only ever written to stop us, which the loop condition sees.
            let listener = shared.listeners.lock().unwrap().by_key.get(&key).cloned();
            let Some(listener) = listener else { continue };
            if state & (libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0 {
                shared.forget(key); // no process uses this command's filter any more
            } else if state & libc::EPOLLIN as u32 != 0 {
                receive(shared, &listener);
            }
        }
    }
    // Closing the listeners fails the calls of whatever is left with ENOSYS.
    shared.stopped.store(true, Ordering::SeqCst);
    let keys: Vec<u64> = shared.listeners.lock().unwrap().by_key.keys().copied().collect();
    keys.into_iter().for_each(|key| shared.forget(key));
    // Again until none is left (or it takes too long to wait for): a thread
    // that had not reached its connect() yet is cut short on a later round.
    let deadline = Instant::now() + Duration::from_secs(1);
    while shared.abort_orphaned_connects() > 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    shared.sockets.clear();
}

/// Take one call from a listener that has some, and answer it on a thread of its own.
fn receive(shared: &Arc<Shared>, listener: &Arc<OwnedFd>) {
    let mut req: Notif = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(listener.as_raw_fd(), SECCOMP_IOCTL_NOTIF_RECV as libc::Ioctl, &mut req) } != 0 {
        return; // the caller died or was interrupted in the meantime
    }
    // One thread per call, so a slow connect does not hold up the others,
    // but a bounded number of them for the sandbox.
    if shared.pending.fetch_add(1, Ordering::SeqCst) >= MAX_PENDING_CALLS {
        shared.pending.fetch_sub(1, Ordering::SeqCst);
        respond(listener, req.id, Verdict::Return(-libc::EAGAIN));
        return;
    }
    let (worker, worker_listener) = (Arc::clone(shared), Arc::clone(listener));
    let spawned = std::thread::Builder::new().stack_size(WORKER_STACK).spawn(move || {
        let verdict = match req.data.nr as libc::c_long {
            libc::SYS_socket => on_socket(&worker_listener, &req, &worker.sockets),
            libc::SYS_listen => on_listen(&worker_listener, &req, &worker.sockets),
            _ => on_connect(&worker_listener, &req, &worker),
        };
        respond(&worker_listener, req.id, verdict);
        worker.pending.fetch_sub(1, Ordering::SeqCst);
    });
    if spawned.is_err() {
        shared.pending.fetch_sub(1, Ordering::SeqCst);
        respond(listener, req.id, Verdict::Return(-libc::EAGAIN));
    }
}

/// What to tell the kernel about one intercepted call.
enum Verdict {
    /// Run the syscall as the sandbox asked.
    Continue,
    /// Return this from the syscall: 0, or a negative errno.
    Return(i32),
    /// Already answered (by `SECCOMP_ADDFD_FLAG_SEND`).
    Answered,
}

fn respond(listener: &OwnedFd, id: u64, verdict: Verdict) {
    let (error, flags) = match verdict {
        Verdict::Continue => (0, SECCOMP_USER_NOTIF_FLAG_CONTINUE),
        Verdict::Return(rc) => (rc.min(0), 0),
        Verdict::Answered => return,
    };
    let mut resp = NotifResp { id, val: 0, error, flags };
    unsafe { libc::ioctl(listener.as_raw_fd(), SECCOMP_IOCTL_NOTIF_SEND as libc::Ioctl, &mut resp) };
}

/// Whether the intercepted call is still waiting for an answer. Also proves
/// that what was read through the notification's pid came from the caller.
fn still_pending(listener: &OwnedFd, id: u64) -> bool {
    let mut id = id;
    unsafe { libc::ioctl(listener.as_raw_fd(), SECCOMP_IOCTL_NOTIF_ID_VALID as libc::Ioctl, &mut id) == 0 }
}

fn last_errno() -> i32 {
    -std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

/// `socket()` for TCP over IP (the filter refused everything else): create it
/// here, keep a handle, and install it as the call's result.
fn on_socket(listener: &OwnedFd, req: &Notif, sockets: &Sockets) -> Verdict {
    let [domain, kind, protocol, ..] = req.data.args.map(|arg| arg as libc::c_int);
    let fd = unsafe { libc::socket(domain, kind | libc::SOCK_CLOEXEC, protocol) };
    if fd < 0 {
        return Verdict::Return(last_errno());
    }
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return Verdict::Return(last_errno());
    }
    let inode = stat.st_ino as u64;
    let mut addfd = NotifAddfd {
        id: req.id,
        flags: SECCOMP_ADDFD_FLAG_SEND,
        srcfd: fd as u32,
        newfd: 0,
        newfd_flags: if kind & libc::SOCK_CLOEXEC != 0 { libc::O_CLOEXEC as u32 } else { 0 },
    };
    // Registered before the caller can see it, so its connect() finds it.
    if !sockets.hold(inode, sock) {
        return Verdict::Return(-libc::EMFILE);
    }
    if unsafe { libc::ioctl(listener.as_raw_fd(), SECCOMP_IOCTL_NOTIF_ADDFD as libc::Ioctl, &mut addfd) } < 0 {
        let err = last_errno();
        sockets.release(inode, false);
        return Verdict::Return(err);
    }
    Verdict::Answered
}

/// The inode of the socket at `fd` in process `pid`.
fn caller_socket(pid: u32, fd: u64) -> Result<u64, i32> {
    match std::fs::read_link(format!("/proc/{pid}/fd/{fd}")) {
        Ok(link) => socket_inode_of(&link).ok_or(-libc::ENOTSOCK),
        Err(_) => Err(-libc::EBADF),
    }
}

/// `listen()`: a listening socket will not connect, so stop holding it (a
/// held listener would stay bound after the sandbox closed it).
fn on_listen(listener: &OwnedFd, req: &Notif, sockets: &Sockets) -> Verdict {
    let inode = caller_socket(req.pid, req.data.args[0]);
    // As in `on_connect`: only trust what was read through a pid that is still the caller's.
    if !still_pending(listener, req.id) {
        return Verdict::Return(-libc::EINTR);
    }
    if let Ok(inode) = inode {
        sockets.release(inode, false);
    }
    Verdict::Continue
}

fn on_connect(listener: &Arc<OwnedFd>, req: &Notif, shared: &Shared) -> Verdict {
    let (policy, sockets) = (&shared.policy, &shared.sockets);
    let [fd, addr_ptr, addr_len, ..] = req.data.args;
    let len = addr_len as usize;
    if !(2..=MAX_SOCKADDR).contains(&len) {
        return Verdict::Return(-libc::EINVAL);
    }
    let mut addr = [0u8; MAX_SOCKADDR];
    let read = std::fs::File::open(format!("/proc/{}/mem", req.pid))
        .and_then(|mem| mem.read_exact_at(&mut addr[..len], addr_ptr));
    let inode = caller_socket(req.pid, fd);
    // The pid may have been reused since the notification was queued; only
    // trust what we read through it if the notification is still alive.
    if !still_pending(listener, req.id) {
        return Verdict::Return(-libc::EINTR);
    }
    if let Err(e) = read {
        // Usually a process that changed user or made itself non-dumpable (see
        // the README). Said once per sandbox: the sandbox decides how often it happens.
        if !shared.warned.swap(true, Ordering::Relaxed) {
            eprintln!(
                "sbx-server: network: connect() refused, cannot check its address (pid {}: {e}). A process that \
                 runs as another user or is not dumpable cannot connect under a network allowlist.",
                req.pid
            );
        }
        return Verdict::Return(-libc::EACCES);
    }
    let Some(dest) = parse_sockaddr(&addr[..len]) else {
        // Not an IP destination. If the address is swapped for an IP one before
        // the kernel re-reads it, Landlock refuses the connect.
        return Verdict::Continue;
    };
    if !policy.allows(dest.ip(), dest.port()) {
        return Verdict::Return(-libc::EACCES);
    }
    let inode = match inode {
        Ok(inode) => inode,
        Err(err) => return Verdict::Return(err),
    };
    let Some(sock) = sockets.handle(inode) else {
        // Already connected, or a socket this sandbox's supervisor did not create.
        let connected = sockets.connected.lock().unwrap().contains(&inode);
        return Verdict::Return(if connected { -libc::EISCONN } else { -libc::EACCES });
    };
    // Connect the caller's own socket to the address we checked, from our
    // copy of it: changing the sandbox's memory now has no effect. If fd now
    // names another socket, we still connect one of the sandbox's sockets to
    // an allowed address.
    let key = (listener.as_raw_fd(), req.id);
    let connecting =
        Connecting { listener: Arc::clone(listener), id: req.id, sock: Arc::clone(&sock), orphaned: false };
    shared.connecting.lock().unwrap().insert(key, connecting);
    // Registered first: a supervisor that stops from here on cuts this connect short.
    let rc = if shared.stopped.load(Ordering::SeqCst) {
        -libc::EINTR
    } else {
        connect_like_caller(listener, req.id, &sock, &addr[..len])
    };
    shared.connecting.lock().unwrap().remove(&key);
    if rc == 0 {
        sockets.release(inode, true);
    }
    Verdict::Return(rc)
}

/// `connect()` the caller's socket, with the semantics the caller expects.
///
/// A non-blocking socket is connected as is: the result (EINPROGRESS,
/// EALREADY, EISCONN, ...) is exactly what the caller would have got. A
/// blocking one is connected without blocking, then waited for here, so the
/// wait ends as soon as the caller goes away (killed, timed out, interrupted)
/// and honors the socket's SO_SNDTIMEO like a kernel blocking connect.
fn connect_like_caller(listener: &OwnedFd, id: u64, sock: &OwnedFd, addr: &[u8]) -> i32 {
    let fd = sock.as_raw_fd();
    let connect = || {
        let rc = unsafe { libc::connect(fd, addr.as_ptr().cast(), addr.len() as libc::socklen_t) };
        if rc == 0 {
            0
        } else {
            last_errno()
        }
    };
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return last_errno();
    }
    if flags & libc::O_NONBLOCK != 0 {
        return connect();
    }
    // The flag is on the shared open file description; restore it once done.
    unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    let result = (|| {
        let rc = connect();
        if rc != -libc::EINPROGRESS {
            return rc;
        }
        // `checked_add`: the sandbox sets the timeout, and a panic here would be the server's.
        let deadline = send_timeout(fd).and_then(|timeout| Instant::now().checked_add(timeout));
        loop {
            let mut pfd = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
            if unsafe { libc::poll(&mut pfd, 1, 100) } > 0 {
                break;
            }
            if !still_pending(listener, id) {
                return -libc::EINTR;
            }
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return -libc::EINPROGRESS; // what a timed-out blocking connect returns
            }
        }
        let mut err: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        unsafe {
            libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_ERROR, (&mut err as *mut libc::c_int).cast(), &mut len)
        };
        -err
    })();
    unsafe { libc::fcntl(fd, libc::F_SETFL, flags) };
    result
}

/// The socket's SO_SNDTIMEO, which bounds a blocking connect; None if unset.
fn send_timeout(fd: RawFd) -> Option<Duration> {
    let mut tv = libc::timeval { tv_sec: 0, tv_usec: 0 };
    let mut len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDTIMEO, (&mut tv as *mut libc::timeval).cast(), &mut len)
    };
    let timeout = Duration::new(tv.tv_sec as u64, tv.tv_usec as u32 * 1000);
    (rc == 0 && !timeout.is_zero()).then_some(timeout)
}

/// The IP destination of a `sockaddr`, or None for any other family.
fn parse_sockaddr(raw: &[u8]) -> Option<SocketAddr> {
    let family = u16::from_ne_bytes([raw[0], raw[1]]) as i32;
    match family {
        libc::AF_INET if raw.len() >= 8 => {
            let port = u16::from_be_bytes([raw[2], raw[3]]);
            Some(SocketAddr::from((Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]), port)))
        }
        libc::AF_INET6 if raw.len() >= 24 => {
            let port = u16::from_be_bytes([raw[2], raw[3]]);
            let octets: [u8; 16] = raw[8..24].try_into().unwrap();
            Some(SocketAddr::from((Ipv6Addr::from(octets), port)))
        }
        // A short IP sockaddr: let the kernel reject it (EINVAL).
        libc::AF_INET | libc::AF_INET6 => Some(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fake_resolve(host: &str) -> Result<Vec<IpAddr>, String> {
        match host {
            "vllm.internal" => Ok(vec!["10.0.3.7".parse().unwrap()]),
            // A CDN name: many addresses for one entry.
            "cdn.example" => Ok((0..=255).map(|i| IpAddr::from([198, 51, 100, i])).collect()),
            _ => Err(format!("cannot resolve {host:?}")),
        }
    }

    fn policy(entries: &[&str]) -> Policy {
        Policy::parse_with(&json!({"allow": entries}), fake_resolve).unwrap()
    }

    fn allows(p: &Policy, dest: &str) -> bool {
        let dest: SocketAddr = dest.parse().unwrap();
        p.allows(dest.ip(), dest.port())
    }

    #[test]
    fn resolved_rules_are_limited_at_creation() {
        // Each `cdn.example` entry expands to 256 rules: 4 of them fit, 5 do not.
        assert_eq!(policy(&["cdn.example"; 4]).rules.len(), MAX_RULES);
        let err = Policy::parse_with(&json!({"allow": vec!["cdn.example"; 5]}), fake_resolve).unwrap_err();
        assert!(err.contains("resolves to 1280 addresses"), "{err}");
    }

    #[test]
    fn none_allows_nothing() {
        let p = Policy::parse(&json!("none")).unwrap();
        assert!(!p.needs_supervisor());
        assert!(!allows(&p, "127.0.0.1:80"));
        assert!(!allows(&p, "[::1]:80"));
    }

    #[test]
    fn ranges_addresses_ports_and_hostnames() {
        let p =
            policy(&["10.0.0.0/8", "203.0.113.10:443", "[2001:db8::1]:8000", "2001:db8:1::/48", "vllm.internal:8000"]);
        assert!(p.needs_supervisor());
        assert!(allows(&p, "10.1.2.3:22"));
        assert!(!allows(&p, "11.0.0.1:22"));
        assert!(allows(&p, "203.0.113.10:443"));
        assert!(!allows(&p, "203.0.113.10:80"));
        assert!(allows(&p, "[2001:db8::1]:8000"));
        assert!(!allows(&p, "[2001:db8::1]:8001"));
        assert!(allows(&p, "[2001:db8:1:ffff::5]:1"));
        // An IPv4-mapped IPv6 destination is checked as the IPv4 address it is.
        assert!(allows(&p, "[::ffff:10.0.0.1]:80"));
        assert!(!allows(&p, "[::ffff:11.0.0.1]:80"));
        // A hostname allows the addresses it resolved to, on its port only.
        assert!(allows(&p, "10.0.3.7:8000"));
        assert_eq!(p.hosts, vec![("vllm.internal".to_string(), vec!["10.0.3.7".parse().unwrap()])]);
    }

    #[test]
    fn prefixes_that_are_not_byte_aligned() {
        let p = policy(&["192.168.4.0/22"]);
        assert!(allows(&p, "192.168.7.255:1"));
        assert!(!allows(&p, "192.168.8.0:1"));
        assert!(allows(&policy(&["0.0.0.0/0"]), "8.8.8.8:53"));
    }

    #[test]
    fn invalid_policies_are_rejected() {
        for bad in [
            json!("all"),
            json!({"allow": "10.0.0.0/8"}),
            json!({"allow": [1]}),
            json!({"allow": [], "deny": []}),
            json!({"allow": ["10.0.0.0/33"]}),
            json!({"allow": ["10.0.0.1:0"]}),
            json!({"allow": ["10.0.0.1:http"]}),
            json!({"allow": ["[::1"]}),
            json!({"allow": ["bad host"]}),
            json!({"allow": ["unknown.internal"]}),
        ] {
            assert!(Policy::parse_with(&bad, fake_resolve).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn the_filter_assembles() {
        // Every jump must land inside the program, which `assemble` asserts.
        for notify in [false, true] {
            let prog = build_filter(notify);
            assert!(prog.len() < 64);
            assert_eq!(prog.last().unwrap().code, BPF_RET_K);
        }
    }

    #[test]
    fn the_filter_refuses_source_routing() {
        // Installed for real in a child: the setsockopt calls that set a source
        // route fail with EPERM, other options keep working.
        let filter = build_filter(false);
        let lsrr = [131u8, 7, 4, 10, 0, 2, 2, 0];
        let srh = [0u8, 2, 4, 0, 0, 0, 0, 0, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let cases: [(libc::c_int, libc::c_int, libc::c_int, &[u8], libc::c_int); 6] = [
            (libc::AF_INET, libc::IPPROTO_IP, libc::IP_OPTIONS, &lsrr, libc::EPERM),
            (libc::AF_INET6, libc::IPPROTO_IPV6, libc::IPV6_RTHDR, &srh, libc::EPERM),
            (libc::AF_INET6, libc::IPPROTO_IPV6, libc::IPV6_2292RTHDR, &srh, libc::EPERM),
            (libc::AF_INET6, libc::IPPROTO_IPV6, libc::IPV6_2292PKTOPTIONS, &[], libc::EPERM),
            (libc::AF_INET, libc::IPPROTO_IP, libc::IP_TOS, &[0x10, 0, 0, 0], 0),
            (libc::AF_INET6, libc::IPPROTO_TCP, libc::TCP_NODELAY, &[1, 0, 0, 0], 0),
        ];
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0);
            if pid == 0 {
                // No allocation in the child: exit with the index of the first case that failed.
                let prog = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_ptr() as *mut _ };
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                    || libc::syscall(libc::SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0
                {
                    libc::_exit(100);
                }
                for (i, &(family, level, name, value, expected)) in cases.iter().enumerate() {
                    let fd = libc::socket(family, libc::SOCK_STREAM, 0);
                    let rc = libc::setsockopt(fd, level, name, value.as_ptr().cast(), value.len() as libc::socklen_t);
                    let got = if rc == 0 { 0 } else { *libc::__errno_location() };
                    if fd < 0 || got != expected {
                        libc::_exit(1 + i as i32);
                    }
                }
                libc::_exit(0);
            }
            let mut status = 0;
            assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
            assert!(libc::WIFEXITED(status));
            assert_eq!(libc::WEXITSTATUS(status), 0, "1 + index of the failing case, or 100: no filter");
        }
    }

    #[test]
    fn sockaddrs_are_decoded() {
        let mut v4 = [0u8; 16];
        v4[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        v4[2..4].copy_from_slice(&443u16.to_be_bytes());
        v4[4..8].copy_from_slice(&[10, 0, 3, 7]);
        assert_eq!(parse_sockaddr(&v4), Some("10.0.3.7:443".parse().unwrap()));
        let mut unix = [0u8; 16];
        unix[..2].copy_from_slice(&(libc::AF_UNIX as u16).to_ne_bytes());
        assert_eq!(parse_sockaddr(&unix), None);
    }

    fn allowlist(entries: &[&str]) -> Arc<Policy> {
        Arc::new(policy(entries))
    }

    fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !done() {
            assert!(Instant::now() < deadline, "timed out waiting until {what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn descriptor_shares_stay_under_the_server_limit() {
        assert_eq!(fd_share_of(1 << 20, 1), MAX_SUPERVISOR_FDS);
        assert_eq!(fd_share_of(1 << 20, 64), 4096);
        assert_eq!(fd_share_of(1024, 1), 256);
        assert_eq!(fd_share_of(1024, 64), 4);
        // The listeners and the sockets of every supervisor together take at
        // most half of what the server may open.
        for (limit, sandboxes) in [(1024, 1), (1024, 64), (4096, 64), (1 << 20, 4096)] {
            assert!(2 * fd_share_of(limit, sandboxes) as u64 * sandboxes as u64 <= limit / 2, "{limit} / {sandboxes}");
        }
        // A limit too low to share still leaves each sandbox one command at a time.
        assert_eq!(fd_share_of(16, 64), 1);
        assert_eq!(fd_share_of(1024, usize::MAX), 1);
    }

    #[test]
    fn only_an_allowlist_starts_a_supervisor() {
        let none = Network::new(Arc::new(Policy::parse(&json!("none")).unwrap()), None, 1).unwrap();
        assert!(none.supervisor.is_none());
        none.shutdown();
        assert!(Network::new(allowlist(&["127.0.0.1"]), None, 1).unwrap().supervisor.is_some());
    }

    /// A pipe stands in for a seccomp listener: its read end hangs up when the
    /// write end closes, like a listener when the last process of its command exits.
    fn fake_listener() -> (OwnedFd, OwnedFd) {
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    #[test]
    fn listeners_are_bounded_dropped_with_their_command_and_refused_once_stopped() {
        let network = Network::supervised(allowlist(&["127.0.0.1"]), None, 2).unwrap();
        let shared = &network.supervisor.as_ref().unwrap().shared;
        let watched = || shared.listeners.lock().unwrap().by_key.len();
        let (first, first_command) = fake_listener();
        let (second, _second_command) = fake_listener();
        shared.reserve().unwrap().register(first).unwrap();
        // A command that is starting counts too: its listener is on its way.
        let starting = shared.reserve().unwrap();
        // The sandbox's share of the server's descriptors is used up: a third
        // command is refused before it is spawned.
        assert!(shared.reserve().err().unwrap().contains("max 2"));
        starting.register(second).unwrap();
        assert!(shared.reserve().err().unwrap().contains("max 2"));
        // The last process of the first command exits: nothing is kept for it.
        drop(first_command);
        wait_until("the listener of an exited command is dropped", || watched() == 1);
        // A command that fails to start gives its place back.
        drop(shared.reserve().unwrap());
        let (third, _third_command) = fake_listener();
        shared.reserve().unwrap().register(third).unwrap();
        assert_eq!(shared.listeners.lock().unwrap().starting, 0);

        network.shutdown();
        assert_eq!(watched(), 0, "a stopped supervisor still holds listeners");
        assert!(shared.reserve().err().unwrap().contains("stopped"));
        network.shutdown(); // and again, as when the sandbox entry is dropped after a delete
    }

    #[test]
    fn a_host_mode_supervisor_needs_the_sandbox_filesystem_ids() {
        let me = unsafe { libc::getuid() };
        // Our own uid is the one any user may take.
        assert!(Network::supervised(allowlist(&["127.0.0.1"]), Some(me), 8).is_ok());
        if me != 0 {
            // Without them it could not check a single connect(): no supervisor, so no sandbox.
            let err = Network::supervised(allowlist(&["127.0.0.1"]), Some(me + 1), 8).err().unwrap();
            assert!(err.contains("filesystem ids"), "{err}");
        }
    }

    const HELPER: &str = "SBX_NETWORK_TEST_HELPER";

    /// Not a test: the process that the test below leaves behind, run from this binary.
    #[test]
    fn helper_process() {
        let Ok(spec) = std::env::var(HELPER) else { return };
        let spec: Vec<&str> = spec.split(' ').collect();
        let [go, allowed, refused] = spec[..] else { std::process::exit(2) };
        unsafe { libc::setsid() };
        // Until the command that started us has exited and was reaped.
        let deadline = Instant::now() + Duration::from_secs(30);
        while !std::path::Path::new(go).exists() {
            if Instant::now() > deadline {
                std::process::exit(3);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let refused = match std::net::TcpStream::connect(refused) {
            Ok(_) => 0,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        let mut allowed = std::net::TcpStream::connect(allowed).expect("the allowed destination");
        allowed.write_all(refused.to_string().as_bytes()).unwrap();
        std::process::exit(0);
    }

    /// huggingface_hub#5452: `server &` in one command, used from the next one.
    /// The supervisor used to end with the command, and every socket call of
    /// what the command left behind then failed with ENOSYS.
    #[test]
    fn a_process_that_outlives_its_command_stays_supervised() {
        use std::io::Read;
        use std::os::unix::process::CommandExt;
        if crate::landlock::connect_ruleset().is_err() {
            eprintln!("skipped: needs Landlock ABI 4");
            return;
        }
        // Like the server: orphans re-parent to us, and stay processes whose
        // memory we may read under Yama.
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
        let allowed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let refused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (allowed_addr, refused_addr) = (allowed.local_addr().unwrap(), refused.local_addr().unwrap());
        let network = Network::supervised(allowlist(&[&allowed_addr.to_string()]), None, 8).unwrap();
        let shared = &network.supervisor.as_ref().unwrap().shared;
        let go = std::env::temp_dir().join(format!("sbx-network-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&go);

        // The command exits at once and leaves a process behind.
        let prepared = network.prepare().unwrap();
        let mut command = std::process::Command::new("/bin/sh");
        command
            .args(["-c", "\"$0\" --exact network::tests::helper_process --nocapture >/dev/null 2>&1 &"])
            .arg(std::env::current_exe().unwrap())
            .env(HELPER, format!("{} {allowed_addr} {refused_addr}", go.display()));
        unsafe { command.pre_exec(prepared.hook()) };
        let mut child = match command.spawn() {
            Ok(child) => child,
            // The tests themselves run under a seccomp listener (a sandboxed
            // build): the kernel allows one per process.
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {
                eprintln!("skipped: already under a seccomp listener");
                return;
            }
            Err(e) => panic!("cannot spawn the command: {e}"),
        };
        prepared.attach().unwrap();
        assert!(child.wait().unwrap().success());
        std::fs::write(&go, b"").unwrap();

        // What it left behind still reaches the allowlist, and only the allowlist.
        allowed.set_nonblocking(true).unwrap();
        refused.set_nonblocking(true).unwrap();
        let mut stream = None;
        wait_until("the detached process connects", || {
            stream = allowed.accept().ok().map(|(stream, _)| stream);
            stream.is_some()
        });
        let _ = std::fs::remove_file(&go);
        let mut stream = stream.unwrap();
        stream.set_nonblocking(false).unwrap();
        let mut refused_with = String::new();
        stream.read_to_string(&mut refused_with).unwrap();
        assert_eq!(refused_with, libc::EACCES.to_string(), "errno of the connect() outside the allowlist");
        assert!(refused.accept().is_err(), "a connection outside the allowlist went through");
        // And once it is gone, the supervisor keeps nothing for its command.
        wait_until("the listener of the command is dropped", || shared.listeners.lock().unwrap().by_key.is_empty());
    }
}
