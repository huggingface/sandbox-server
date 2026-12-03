#!/bin/sh
# Live regression for network policies (`SBX_NETWORK`, `network` on create).
#
# The property under test: a command run under a policy reaches exactly the
# destinations the policy allows -- nothing with "none" -- while the server,
# unix sockets and local listening keep working. So does every process the
# command leaves behind, for as long as the sandbox exists, and nothing a
# sandbox does stops the supervisor that enforces an allowlist, or takes from
# it what the other sandboxes need. Needs root and Landlock ABI 4.
#
#   docker run --rm -v "$PWD:/src" -w /src ubuntu:24.04 sh scripts/network-regression.sh
set -eu

BIN=${BIN:-target/x86_64-unknown-linux-musl/release/sbx-server}
PORT=${PORT:-49601}
TOKEN=t
U="http://127.0.0.1:$PORT"
failures=0

say()  { printf '\n=== %s\n' "$1"; }
pass() { printf '  ok    %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; failures=$((failures + 1)); }

command -v curl >/dev/null && command -v python3 >/dev/null ||
    { apt-get update -qq && apt-get install -y -qq curl python3 ca-certificates >/dev/null; }
[ -f "$BIN" ] || cargo build --release --target x86_64-unknown-linux-musl

# Probes live in a system dir, which pooled sandboxes can read under Landlock.
cat >/usr/local/bin/sbxprobe <<'EOF'
#!/usr/bin/env python3
import asyncio, errno, os, socket, sys, urllib.request
kind = sys.argv[1]
if kind == "detach":  # detach OUT ARGS...: run the probe with ARGS from a daemon, once this command is over
    out = sys.argv[2]
    if os.fork():
        os._exit(0)
    os.setsid()
    if os.fork():
        os._exit(0)
    fd = os.open(out + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    for std in (1, 2):
        os.dup2(fd, std)
    os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
    import subprocess, time
    time.sleep(2)
    subprocess.run([sys.executable, sys.argv[0]] + sys.argv[3:])
    os.rename(out + ".tmp", out)
    os._exit(0)
if kind == "after":  # after PID ARGS...: run the probe with ARGS once process PID is gone
    import time
    while os.path.exists(f"/proc/{sys.argv[2]}"):
        time.sleep(0.1)
    os.execv(sys.executable, [sys.executable, sys.argv[0]] + sys.argv[3:])
try:
    if kind == "tcp":
        socket.create_connection((sys.argv[2], int(sys.argv[3])), timeout=5).close()
    elif kind == "async":
        async def main():
            r, w = await asyncio.wait_for(asyncio.open_connection(sys.argv[2], int(sys.argv[3])), 5)
            w.write(b"GET / HTTP/1.0\r\n\r\n")
            assert (await r.read(12)).startswith(b"HTTP/1.0 200")
        asyncio.run(main())
    elif kind == "epoll":  # registered with epoll before connect()
        import select
        s = socket.socket(); s.setblocking(False)
        ep = select.epoll(); ep.register(s, select.EPOLLOUT | select.EPOLLET); ep.poll(0)
        assert s.connect_ex((sys.argv[2], int(sys.argv[3]))) == errno.EINPROGRESS
        assert ep.poll(2), "epoll missed the connection"
    elif kind == "dup":  # a duplicate descriptor sees the connection, a second connect() is EISCONN
        import os
        s = socket.socket(); other = socket.socket(fileno=os.dup(s.fileno()))
        s.connect((sys.argv[2], int(sys.argv[3])))
        other.getpeername()
        assert s.connect_ex((sys.argv[2], int(sys.argv[3]))) == errno.EISCONN
    elif kind == "hang":  # blocking connects that never complete
        import threading
        for _ in range(8):
            threading.Thread(target=lambda: socket.create_connection((sys.argv[2], int(sys.argv[3]))), daemon=True).start()
        threading.Event().wait()
    elif kind == "race":  # the same, on sockets made blocking again while the supervisor connects them
        import fcntl, signal, time
        for _ in range(32):
            s = socket.socket()
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_SYNCNT, 127)  # retry for hours
            flipper = os.fork()
            if flipper == 0:
                while True:
                    fcntl.fcntl(s, fcntl.F_SETFL, 0)
            time.sleep(0.02)
            if os.fork() == 0:
                s.connect((sys.argv[2], int(sys.argv[3])))
                os._exit(0)
            time.sleep(0.05)
            os.kill(flipper, signal.SIGKILL); os.waitpid(flipper, 0)
        time.sleep(600)
    elif kind == "srcroute":  # loose source route via another host (IPv4 LSRR)
        socket.socket().setsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, bytes([131, 7, 4, 10, 0, 2, 2, 0]))
    elif kind == "rthdr":  # IPv6 segment routing header via another host
        srh = bytes([0, 2, 4, 0, 0, 0, 0, 0]) + socket.inet_pton(socket.AF_INET6, "fd00::2")
        socket.socket(socket.AF_INET6).setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RTHDR, srh)
    elif kind == "rthdr0":  # RFC 2292 type 0 routing header: no type check, no privilege
        rh0 = bytes([0, 2, 0, 1, 0, 0, 0, 0]) + socket.inet_pton(socket.AF_INET6, "fd00::2")
        socket.socket(socket.AF_INET6).setsockopt(socket.IPPROTO_IPV6, 5, rh0)  # IPV6_2292RTHDR
    elif kind == "udp":
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("1.1.1.1", 53))
    elif kind == "raw":
        socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    elif kind == "ptrace":
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.ptrace(16, int(sys.argv[2]), 0, 0) != 0:  # PTRACE_ATTACH
            raise OSError(ctypes.get_errno(), "ptrace")
    elif kind == "kill":  # kill PID SIGNAL
        os.kill(int(sys.argv[2]), int(sys.argv[3]))
    elif kind == "tgkill":  # tgkill PID SIGNAL: signal each thread of a process
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        pid, sig = int(sys.argv[2]), int(sys.argv[3])
        errors = set()
        for tid in os.listdir(f"/proc/{pid}/task"):
            if libc.syscall(234, pid, int(tid), sig) != 0:
                errors.add(ctypes.get_errno())
        if errors:
            raise OSError(errors.pop() if len(errors) == 1 else errno.EIO, "tgkill")
    elif kind == "mem":  # open another process's memory for writing
        os.close(os.open(f"/proc/{sys.argv[2]}/mem", os.O_RDWR))
    elif kind == "prlimit":  # take every descriptor away from another process
        import resource
        resource.prlimit(int(sys.argv[2]), resource.RLIMIT_NOFILE, (0, 0))
    elif kind == "nice":  # lower the priority of another process
        os.setpriority(os.PRIO_PROCESS, int(sys.argv[2]), 19)
    elif kind == "listen-unix":  # listen on a unix socket (listen() goes to the supervisor too)
        s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[2]); s.listen()
    elif kind == "hoard":  # hoard N OUT: hold up to N unconnected sockets, say in OUT how many, and wait
        import resource, time
        hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
        resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
        held = []
        try:
            for _ in range(int(sys.argv[2])):
                held.append(socket.socket())
        except OSError:
            pass
        with open(sys.argv[3] + ".tmp", "w") as f:
            f.write(f"{len(held)}\n")
        os.rename(sys.argv[3] + ".tmp", sys.argv[3])
        time.sleep(600)
    elif kind == "serve":  # an HTTP server on a local port, until killed
        import http.server
        http.server.HTTPServer(("127.0.0.1", int(sys.argv[2])), http.server.SimpleHTTPRequestHandler).serve_forever()
    elif kind == "unix":
        a, b = socket.socketpair(); a.send(b"x"); assert b.recv(1) == b"x"
    elif kind == "listen":
        s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen()
    elif kind == "http":
        urllib.request.urlopen(sys.argv[2], timeout=10).read(1)
    print("ok")
except OSError as e:
    print("err", errno.errorcode.get(e.errno, e))
except Exception as e:
    print("err", type(e).__name__, e)
EOF
chmod 755 /usr/local/bin/sbxprobe

# Two local services outside any sandbox: one to allow, one to keep out.
python3 -m http.server 18080 --bind 127.0.0.1 >/dev/null 2>&1 &
allowed_srv=$!
python3 -m http.server 18081 --bind 127.0.0.1 >/dev/null 2>&1 &
other_srv=$!
# A service that never accepts: its backlog is full, so connects to it hang.
python3 -c "
import socket, time
s = socket.socket(); s.bind(('127.0.0.1', 18082)); s.listen(0)
c = [socket.socket() for _ in range(2)]
for filler in c:
    filler.setblocking(False); filler.connect_ex(('127.0.0.1', 18082))
time.sleep(3600)" &
stuck_srv=$!
trap 'kill $allowed_srv $other_srv $stuck_srv 2>/dev/null || true' EXIT
sleep 1

start() { # env assignments for the server...
    env SBX_PORT=$PORT SBX_TOKEN=$TOKEN "$@" "$BIN" >/tmp/net.log 2>&1 &
    server=$!
    sleep 1
}
stop() { kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true; }
threads() { sed -n 's/^Threads:[[:space:]]*//p' "/proc/$server/status"; }
fds() { ls "/proc/$server/fd" | wc -l; }

# probe PATH_PREFIX TOKEN ARGS... -> the probe's one-line verdict
probe() {
    prefix=$1 tok=$2
    shift 2
    args=$(printf '"%s",' "$@")
    curl -s -m 60 -H "X-Sandbox-Token: $tok" -X POST "$U$prefix/exec" \
        -d "{\"cmd\":[\"/usr/local/bin/sbxprobe\",${args%,}]}" |
        sed -n 's/^{"data":"\([^"]*\)\\n","event":"stdout"}$/\1/p'
}

# result PATH_PREFIX TOKEN FILE -> the verdict a detached probe wrote to FILE, once it is there
result() {
    out=
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        out=$(curl -s -m 60 -H "X-Sandbox-Token: $2" -X POST "$U$1/exec" -d "{\"cmd\":[\"cat\",\"$3\"]}" |
            sed -n 's/^{"data":"\([^"]*\)\\n","event":"stdout"}$/\1/p')
        [ -z "$out" ] || break
        sleep 1
    done
    echo "$out"
}

# until_is EXPECTED COMMAND...: its output, retried for a while until it is EXPECTED
until_is() {
    want=$1
    shift
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        out=$("$@")
        [ "$out" != "$want" ] || break
        sleep 1
    done
    echo "$out"
}
eventually() { until_is ok "$@"; }

# wait_for FILE -> its content, once it is there (for files the script itself can read)
wait_for() {
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        [ ! -f "$1" ] || break
        sleep 1
    done
    cat "$1" 2>/dev/null || true
}

expect() { # description expected actual
    case $3 in
        $2) pass "$1" ;;
        *) fail "$1: got '$3'" ;;
    esac
}

say "dedicated, network=none"
start SBX_NETWORK=none
expect "tcp to a local service is refused" "err EACCES" "$(probe /v1 $TOKEN tcp 127.0.0.1 18080)"
expect "https to the internet is refused" "err*" "$(probe /v1 $TOKEN http https://huggingface.co)"
expect "udp is refused" "err EACCES" "$(probe /v1 $TOKEN udp)"
expect "raw sockets are refused, even to root" "err EACCES" "$(probe /v1 $TOKEN raw)"
expect "the server cannot be ptraced" "err EPERM" "$(probe /v1 $TOKEN ptrace "$server")"
expect "unix sockets work" "ok" "$(probe /v1 $TOKEN unix)"
expect "listening on tcp works (port proxy)" "ok" "$(probe /v1 $TOKEN listen)"
curl -s -H "X-Sandbox-Token: $TOKEN" "$U/health" | grep -q '"network":"none"' &&
    pass "/health reports the policy" || fail "/health has no network policy"
stop

say "dedicated, allowlist"
start SBX_NETWORK='{"allow":["127.0.0.1:18080","127.0.0.1:18082","huggingface.co:443"]}'
expect "tcp to the allowed service works" "ok" "$(probe /v1 $TOKEN tcp 127.0.0.1 18080)"
expect "non-blocking connect + request work" "ok" "$(probe /v1 $TOKEN async 127.0.0.1 18080)"
expect "another port is refused" "err EACCES" "$(probe /v1 $TOKEN tcp 127.0.0.1 18081)"
expect "an allowed hostname resolves and connects" "ok" "$(probe /v1 $TOKEN http https://huggingface.co/api/models?limit=1)"
expect "any other host is refused" "err*" "$(probe /v1 $TOKEN http https://example.com)"
expect "udp stays refused" "err EACCES" "$(probe /v1 $TOKEN udp)"
expect "an IPv4 source route is refused, even to root" "err EPERM" "$(probe /v1 $TOKEN srcroute)"
expect "an IPv6 routing header is refused, even to root" "err EPERM" "$(probe /v1 $TOKEN rthdr)"
expect "the allowed service is still reachable" "ok" "$(probe /v1 $TOKEN tcp 127.0.0.1 18080)"
expect "epoll registered before connect() sees it complete" "ok" "$(probe /v1 $TOKEN epoll 127.0.0.1 18080)"
expect "dup'd descriptors share the connection, EISCONN works" "ok" "$(probe /v1 $TOKEN dup 127.0.0.1 18080)"
before=$(threads)
curl -s -m 30 -H "X-Sandbox-Token: $TOKEN" -X POST "$U/v1/exec" \
    -d '{"cmd":["/usr/local/bin/sbxprobe","hang","127.0.0.1","18082"],"timeout":1}' >/tmp/hang
grep -q '"timed_out":true' /tmp/hang && pass "pending connects do not outlive a timeout" || fail "hang: $(cat /tmp/hang)"
sleep 1
expect "the server holds no thread for them" "$before" "$(threads)"
# The supervisor connects a blocking socket without blocking, but the socket is
# the sandbox's too: it can make it blocking again in between, and the thread
# that connects it then waits in the kernel. It must not wait there for hours.
curl -s -m 30 -H "X-Sandbox-Token: $TOKEN" -X POST "$U/v1/exec" \
    -d '{"cmd":["/usr/local/bin/sbxprobe","race","127.0.0.1","18082"],"timeout":5}' >/tmp/race
grep -q '"timed_out":true' /tmp/race && pass "nor do connects the sandbox made blocking again" || fail "race: $(cat /tmp/race)"
echo "  (threads still connecting right after the timeout: $(($(threads) - before)))"
expect "the server holds no thread for them either" "$before" "$(until_is "$before" threads)"
expect "the supervisor is not a process of the sandbox" "0" "$(ps -eo args | grep -c '^/.*sbx-server --net-supervise')"
missing() { # PATH_PREFIX TOKEN -> HTTP status and error of exec'ing a program that does not exist
    curl -s -m 30 -H "X-Sandbox-Token: $2" -X POST "$U$1/exec" -d '{"cmd":["/no/such/program"]}' -w ' %{http_code}'
}
expect "a missing program is a spawn error, as without a policy" \
    "*failed to spawn '/no/such/program': No such file or directory*400" "$(missing /v1 $TOKEN)"
grep -q 'huggingface.co' /etc/hosts && pass "hostname pinned in /etc/hosts" || fail "/etc/hosts not pinned"
stop

say "dedicated, allowlist: processes that outlive their command"
# huggingface_hub#5452: the supervisor used to end with each command, and what
# the command left behind then got ENOSYS from every socket call.
start SBX_NETWORK='{"allow":["127.0.0.1:18080","127.0.0.1:18090","127.0.0.1:18091"]}'
rm -f /tmp/sbx-allowed /tmp/sbx-refused
before=$(threads) fds_before=$(fds)
curl -s -m 60 -H "X-Sandbox-Token: $TOKEN" -X POST "$U/v1/exec" \
    -d '{"cmd":"python3 -m http.server 18090 --bind 127.0.0.1 >/tmp/sbx-bg.log 2>&1 & echo $! >/tmp/sbx-bg.pid"}' >/dev/null
expect "a server left in the background by one command is reached from the next" "ok" \
    "$(eventually probe /v1 $TOKEN http http://127.0.0.1:18090/)"
probe /v1 $TOKEN detach /tmp/sbx-daemon serve 18091 >/dev/null
expect "so is a daemon (setsid, double fork)" "ok" "$(eventually probe /v1 $TOKEN http http://127.0.0.1:18091/)"
probe /v1 $TOKEN detach /tmp/sbx-allowed tcp 127.0.0.1 18080 >/dev/null
probe /v1 $TOKEN detach /tmp/sbx-refused tcp 127.0.0.1 18081 >/dev/null
expect "a detached process reaches the allowlist" "ok" "$(result /v1 $TOKEN /tmp/sbx-allowed)"
expect "a detached process is refused elsewhere" "err EACCES" "$(result /v1 $TOKEN /tmp/sbx-refused)"
expect "a new command is refused elsewhere too" "err EACCES" "$(probe /v1 $TOKEN tcp 127.0.0.1 18081)"
kill "$(cat /tmp/sbx-bg.pid)" 2>/dev/null || true
pkill -f 'sbxprobe serve 18091' 2>/dev/null || true
expect "the server keeps no thread once they are gone" "$before" "$(until_is "$before" threads)"
expect "nor any descriptor (listeners, sockets)" "$fds_before" "$(until_is "$fds_before" fds)"
stop

say "dedicated, allowlist: a server that goes away only cuts its sandbox off"
# Commands run as their own user and cannot kill the server (see
# process-supervision-regression.sh), but a server can still exit or crash.
# Whatever the sandbox leaves behind must then be refused everything, the
# allowlist included: nobody answers its calls.
start SBX_NETWORK='{"allow":["127.0.0.1:18080"]}'
rm -f /tmp/sbx-left-allowed /tmp/sbx-left-refused
probe /v1 $TOKEN detach /tmp/sbx-left-allowed after "$server" tcp 127.0.0.1 18080 >/dev/null
probe /v1 $TOKEN detach /tmp/sbx-left-refused after "$server" tcp 127.0.0.1 18081 >/dev/null
kill -9 "$server"
wait "$server" 2>/dev/null || true
expect "what is left cannot reach the allowlist any more" "err ENOSYS" "$(wait_for /tmp/sbx-left-allowed)"
expect "nor anything else" "err ENOSYS" "$(wait_for /tmp/sbx-left-refused)"

say "dedicated, allowlist: as pid 1, the server ignores the sandbox's signals"
# How the server runs in a Job: pid 1 of its pid namespace. Commands run as
# another user anyway; a server that is not root would share its uid with
# them, and as an init it still ignores their signals.
if unshare --pid --fork --mount-proc true 2>/dev/null; then
    env SBX_PORT=$PORT SBX_TOKEN=$TOKEN SBX_NETWORK='{"allow":["127.0.0.1:18080"]}' \
        unshare --pid --fork --mount-proc "$BIN" >/tmp/net.log 2>&1 &
    server=$!
    sleep 1
    for signal in 9 15 19; do
        probe /v1 $TOKEN kill 1 $signal >/dev/null
        probe /v1 $TOKEN tgkill 1 $signal >/dev/null
    done
    probe /v1 $TOKEN kill -1 9 >/dev/null # everything the sandbox may signal
    expect "after kill -9, -15, -19 and kill -1 from the sandbox, the allowlist is reachable" "ok" \
        "$(probe /v1 $TOKEN tcp 127.0.0.1 18080)"
    expect "and everything else still refused" "err EACCES" "$(probe /v1 $TOKEN tcp 127.0.0.1 18081)"
    pkill -9 -P "$server" 2>/dev/null || true # the server itself: a child of unshare
    stop
else
    echo "  skip  (cannot create a pid namespace here)"
fi

say "dedicated, allowlist: a sandbox's share of the server's descriptors"
# One listener per command that still has a running process, out of the
# server's descriptors: 64 of them here, so 16 such commands. One more is
# refused before it runs, and runs again once there is room.
printf '#!/bin/sh\nulimit -n 64\nexec "%s"\n' "$BIN" >/tmp/sbx-few-fds && chmod 755 /tmp/sbx-few-fds
BIN_SAVED=$BIN BIN=/tmp/sbx-few-fds
start SBX_NETWORK='{"allow":["127.0.0.1:18080"]}'
rm -f /tmp/sbx-ran
shell() { # COMMAND -> the response to running it in a shell, and its HTTP status
    curl -s -m 60 -H "X-Sandbox-Token: $TOKEN" -X POST "$U/v1/exec" -d "{\"cmd\":\"$1\"}" -w ' %{http_code}'
}
n=0
while [ $n -lt 16 ]; do
    shell 'sleep 3600 >/dev/null 2>&1 &' >/dev/null
    n=$((n + 1))
done
expect "a command past the sandbox's share is refused" "*too many commands*400" "$(shell 'touch /tmp/sbx-ran')"
[ ! -e /tmp/sbx-ran ] && pass "and did not run at all" || fail "the refused command ran"
grep -q 'ulimit -n' /tmp/net.log && pass "the server's log says the share is small" || fail "no warning: $(cat /tmp/net.log)"
pkill -f 'sleep 3600' 2>/dev/null || true
expect "once they are gone, commands start again" "ok" "$(eventually probe /v1 $TOKEN tcp 127.0.0.1 18080)"
stop
BIN=$BIN_SAVED

say "dedicated, allowlist: the sandbox cannot replace the server binary"
# The supervisor runs without the sandbox's restrictions: it must never be
# whatever file sits at the server's path when the next command starts.
# Commands run as an unprivileged user, so the attempt fails; the supervisor
# is part of the server anyway, never exec'd from that path.
cp "$BIN" /tmp/sbx-server-copy
BIN_SAVED=$BIN BIN=/tmp/sbx-server-copy
start SBX_NETWORK='{"allow":["127.0.0.1:18080"]}'
cat >/usr/local/bin/sbxswap <<'EOF2'
#!/bin/sh
# Replace the server binary with a "supervisor" that runs the command unsupervised.
printf '#!/bin/sh\nshift 3\nexec "$@"\n' >/tmp/fake && chmod +x /tmp/fake && mv /tmp/fake "$1"
EOF2
chmod 755 /usr/local/bin/sbxswap
curl -s -m 30 -H "X-Sandbox-Token: $TOKEN" -X POST "$U/v1/exec" \
    -d '{"cmd":["/usr/local/bin/sbxswap","/tmp/sbx-server-copy"]}' >/dev/null
cmp -s "$BIN_SAVED" /tmp/sbx-server-copy && pass "the binary is unchanged" || fail "the sandbox replaced the server binary"
expect "the next command is still supervised" "err EACCES" "$(probe /v1 $TOKEN tcp 127.0.0.1 18081)"
stop
BIN=$BIN_SAVED

say "dedicated, a policy that cannot be applied stops the server"
start SBX_NETWORK=everything
sleep 1
kill -0 "$server" 2>/dev/null && { fail "server started with an invalid policy"; stop; } || pass "invalid policy refused at startup"

say "host mode, a policy per sandbox"
start SBX_HOST_MODE=1 SBX_MIN_LANDLOCK_ABI=4
create() {
    curl -s -H "X-Sandbox-Token: $TOKEN" -X POST "$U/v1/sandboxes" -d "$1"
}
open_box=$(create '{"count":1}')
none_box=$(create '{"count":1,"network":"none"}')
allow_box=$(create '{"count":1,"network":{"allow":["127.0.0.1:18080"]}}')
id() { echo "$1" | sed 's/.*"id":"\([^"]*\)".*/\1/'; }
tok() { echo "$1" | sed 's/.*"token":"\([^"]*\)".*/\1/'; }
echo "$none_box" | grep -q '"network":"none"' && pass "create echoes the policy" || fail "no policy echo: $none_box"
expect "unrestricted sandbox reaches the other service" "ok" \
    "$(probe /v1/sandboxes/$(id "$open_box") "$(tok "$open_box")" tcp 127.0.0.1 18081)"
expect "isolated sandbox is refused" "err EACCES" \
    "$(probe /v1/sandboxes/$(id "$none_box") "$(tok "$none_box")" tcp 127.0.0.1 18080)"
expect "allowlisted sandbox reaches its service" "ok" \
    "$(probe /v1/sandboxes/$(id "$allow_box") "$(tok "$allow_box")" tcp 127.0.0.1 18080)"
expect "allowlisted sandbox is refused elsewhere" "err EACCES" \
    "$(probe /v1/sandboxes/$(id "$allow_box") "$(tok "$allow_box")" tcp 127.0.0.1 18081)"
expect "allowlisted sandbox: an IPv6 routing header is refused" "err EPERM" \
    "$(probe /v1/sandboxes/$(id "$allow_box") "$(tok "$allow_box")" rthdr)"
expect "allowlisted sandbox: a missing program is a spawn error" \
    "*failed to spawn '/no/such/program': No such file or directory*400" \
    "$(missing /v1/sandboxes/$(id "$allow_box") "$(tok "$allow_box")")"
expect "allowlisted sandbox: epoll and dup'd descriptors work" "ok ok" \
    "$(probe /v1/sandboxes/$(id "$allow_box") "$(tok "$allow_box")" epoll 127.0.0.1 18080) $(probe /v1/sandboxes/$(id "$allow_box") "$(tok "$allow_box")" dup 127.0.0.1 18080)"
code=$(curl -s -o /dev/null -w '%{http_code}' -H "X-Sandbox-Token: $TOKEN" -X POST "$U/v1/sandboxes" \
    -d '{"network":{"allow":["10.0.0.0/33"]}}')
expect "an invalid policy is a 400" "400" "$code"

say "host mode, allowlist: processes that outlive their command"
box=/v1/sandboxes/$(id "$allow_box") boxtok=$(tok "$allow_box")
probe $box "$boxtok" detach allowed tcp 127.0.0.1 18080 >/dev/null
probe $box "$boxtok" detach refused tcp 127.0.0.1 18081 >/dev/null
probe $box "$boxtok" detach listening listen-unix served.sock >/dev/null
expect "a detached process reaches the allowlist" "ok" "$(result $box "$boxtok" allowed)"
expect "a detached process is refused elsewhere" "err EACCES" "$(result $box "$boxtok" refused)"
expect "a detached process listens on a unix socket" "ok" "$(result $box "$boxtok" listening)"

say "host mode, allowlist: the sandbox cannot stop its supervisor"
# The supervisor is threads of the server. They read the sandbox's memory with
# its uid as filesystem uid, and must not become its to signal for that.
expect "it cannot kill the server" "err EPERM" "$(probe $box "$boxtok" kill "$server" 9)"
expect "nor any thread of it" "err EPERM" "$(probe $box "$boxtok" tgkill "$server" 9)"
expect "nor stop it" "err EPERM" "$(probe $box "$boxtok" tgkill "$server" 19)"
expect "nor trace it" "err EPERM" "$(probe $box "$boxtok" ptrace "$server")"
expect "nor write to its memory" "err EACCES" "$(probe $box "$boxtok" mem "$server")"
expect "nor take its descriptors away" "err EPERM" "$(probe $box "$boxtok" prlimit "$server")"
expect "nor lower its priority" "err EPERM" "$(probe $box "$boxtok" nice "$server")"
probe $box "$boxtok" detach survivor tcp 127.0.0.1 18081 >/dev/null
probe $box "$boxtok" kill -1 9 >/dev/null # everything the sandbox may signal
kill -0 "$server" 2>/dev/null && pass "the server survives a kill -1 from the sandbox" || fail "the server died"
expect "afterwards, the allowlist is still reachable" "ok" "$(probe $box "$boxtok" tcp 127.0.0.1 18080)"
expect "and everything else still refused" "err EACCES" "$(probe $box "$boxtok" tcp 127.0.0.1 18081)"
probe $box "$boxtok" detach allowed2 tcp 127.0.0.1 18080 >/dev/null
probe $box "$boxtok" detach refused2 tcp 127.0.0.1 18081 >/dev/null
expect "from a detached process as well: allowed" "ok" "$(result $box "$boxtok" allowed2)"
expect "from a detached process as well: refused" "err EACCES" "$(result $box "$boxtok" refused2)"
expect "the other sandboxes are not affected" "ok err EACCES" \
    "$(probe /v1/sandboxes/$(id "$open_box") "$(tok "$open_box")" tcp 127.0.0.1 18081) $(probe /v1/sandboxes/$(id "$none_box") "$(tok "$none_box")" tcp 127.0.0.1 18080)"

say "host mode, allowlist: a supervisor lives and ends with its sandbox"
sleep 1
before=$(threads)
temp_box=$(create '{"count":1,"network":{"allow":["127.0.0.1:18080"]}}')
[ "$(threads)" -gt "$before" ] && pass "a sandbox with an allowlist gets a supervisor" || fail "no supervisor thread"
probe /v1/sandboxes/$(id "$temp_box") "$(tok "$temp_box")" detach late tcp 127.0.0.1 18080 >/dev/null
curl -s -m 60 -H "X-Sandbox-Token: $(tok "$temp_box")" -X DELETE "$U/v1/sandboxes/$(id "$temp_box")" | grep -q '"deleted":true' &&
    pass "the sandbox is deleted while a detached process runs" || fail "delete failed"
sleep 1
expect "its supervisor is gone with it" "$before" "$(threads)"
expect "the other allowlisted sandbox still works" "ok" "$(probe $box "$boxtok" tcp 127.0.0.1 18080)"
stop

say "host mode, allowlist: one sandbox cannot use up what the others need"
# The supervisor holds a sandbox's unconnected sockets in the server. A sandbox
# that hoards them must hit its own share, and leave the server able to start
# and supervise the commands of the others (also once the server has more
# descriptors open than a sandboxed command may: two hoarders pass 4096).
start SBX_HOST_MODE=1 SBX_MIN_LANDLOCK_ABI=4 SBX_CAPACITY=2
greedy=$(create '{"count":1,"network":{"allow":["127.0.0.1:18080"]}}')
other=$(create '{"count":1,"network":{"allow":["127.0.0.1:18080"]}}')
gbox=/v1/sandboxes/$(id "$greedy") gtok=$(tok "$greedy")
for n in 1 2; do
    curl -s -m 60 -H "X-Sandbox-Token: $gtok" -X POST "$U$gbox/processes" \
        -d "{\"cmd\":[\"/usr/local/bin/sbxprobe\",\"hoard\",\"3000\",\"hoard$n\"]}" >/dev/null
done
echo "  (hoarded sockets: $(result $gbox "$gtok" hoard1) + $(result $gbox "$gtok" hoard2))"
expect "the other sandbox still starts commands and connects" "ok" \
    "$(probe /v1/sandboxes/$(id "$other") "$(tok "$other")" tcp 127.0.0.1 18080)"
expect "and is still refused elsewhere" "err EACCES" \
    "$(probe /v1/sandboxes/$(id "$other") "$(tok "$other")" tcp 127.0.0.1 18081)"
curl -s -m 60 -H "X-Sandbox-Token: $gtok" -X DELETE "$U$gbox" >/dev/null
stop

[ "$failures" -eq 0 ] && echo "\nall network checks passed" || { echo "\n$failures failure(s)"; exit 1; }
