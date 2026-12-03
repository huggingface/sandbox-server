#!/bin/sh
# Live regression for network policies (`SBX_NETWORK`, `network` on create).
#
# The property under test: a command run under a policy reaches exactly the
# destinations the policy allows -- nothing with "none" -- while the server,
# unix sockets and local listening keep working. Needs root and Landlock ABI 4.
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
import asyncio, errno, socket, sys, urllib.request
kind = sys.argv[1]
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
c = [socket.create_connection(('127.0.0.1', 18082)) for _ in range(2)]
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

# probe PATH_PREFIX TOKEN ARGS... -> the probe's one-line verdict
probe() {
    prefix=$1 tok=$2
    shift 2
    args=$(printf '"%s",' "$@")
    curl -s -m 60 -H "X-Sandbox-Token: $tok" -X POST "$U$prefix/exec" \
        -d "{\"cmd\":[\"/usr/local/bin/sbxprobe\",${args%,}]}" |
        sed -n 's/^{"data":"\([^"]*\)\\n","event":"stdout"}$/\1/p'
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
start SBX_NETWORK='{"allow":["127.0.0.1:18080","huggingface.co:443"]}'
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
threads() { sed -n 's/^Threads:[[:space:]]*//p' "/proc/$server/status"; }
before=$(threads)
curl -s -m 30 -H "X-Sandbox-Token: $TOKEN" -X POST "$U/v1/exec" \
    -d '{"cmd":["/usr/local/bin/sbxprobe","hang","127.0.0.1","18082"],"timeout":1}' >/tmp/hang
grep -q '"timed_out":true' /tmp/hang && pass "pending connects do not outlive a timeout" || fail "hang: $(cat /tmp/hang)"
sleep 1
expect "the server holds no thread for them" "$before" "$(threads)"
expect "no supervisor is left behind" "0" "$(ps -eo args | grep -c '^/.*sbx-server --net-supervise')"
missing() { # PATH_PREFIX TOKEN -> HTTP status and error of exec'ing a program that does not exist
    curl -s -m 30 -H "X-Sandbox-Token: $2" -X POST "$U$1/exec" -d '{"cmd":["/no/such/program"]}' -w ' %{http_code}'
}
expect "a missing program is a spawn error, as without a policy" \
    "*failed to spawn '/no/such/program': No such file or directory*400" "$(missing /v1 $TOKEN)"
grep -q 'huggingface.co' /etc/hosts && pass "hostname pinned in /etc/hosts" || fail "/etc/hosts not pinned"
stop

say "dedicated, allowlist: the sandbox cannot replace the server binary"
# The supervisor runs without the sandbox's restrictions: it must not be
# whatever file sits at the server's path when the next command starts.
# Commands run as an unprivileged user, so the attempt fails; the supervisor
# is exec'd through /proc/self/exe anyway.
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
stop

[ "$failures" -eq 0 ] && echo "\nall network checks passed" || { echo "\n$failures failure(s)"; exit 1; }
