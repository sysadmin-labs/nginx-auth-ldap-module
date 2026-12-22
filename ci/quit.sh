#!/bin/sh
#
# Quit and reload nginx while it cannot reach its directory.
#
# nginx lets a worker that is shutting down go once it has no timer left
# that it may not cancel.  Every way the module has of failing to reach a
# directory used to leave such a timer: the next attempt after a refused
# connect, after a connection the directory dropped, after a name the
# resolver did not answer, and the timer of a bind the directory never
# answers.  The worker stayed for ever, with its master after a quit, and
# one generation more after every reload.
#
# usage: ci/quit.sh <nginx binary>
#
# QUIT_PORT is the first of four ports this uses, QUIT_LOAD_MODULE the path
# of ngx_http_auth_ldap_module.so for a loadable build.

set -eu

NGINX=${1:?path to the nginx binary missing}
SRC=$(cd "$(dirname "$0")/.." && pwd)
WORK=${CI_WORK:-$SRC/ci-work}/quit
PORT=${QUIT_PORT:-18640}
CLOSED=$((PORT + 1))    # nothing listens here
SILENT=$((PORT + 2))    # accepts and never answers
DNS=$((PORT + 3))       # a nameserver that is not there, over UDP

# how long a quit or a reload may take, in tenths of a second
LIMIT=100

command -v curl > /dev/null || { echo "curl(1) is needed" >&2; exit 2; }
command -v python3 > /dev/null || { echo "python3 is needed" >&2; exit 2; }

rm -rf "$WORK"
mkdir -p "$WORK/conf" "$WORK/logs" "$WORK/html"
echo in > "$WORK/html/in.txt"
chmod 644 "$WORK/html/in.txt"

fail=0
note() {
	echo "  $1" >&2
	fail=1
}

master=
silent=
cleanup() {
	# whatever is left is taken down, so that a failed run leaves nothing
	if [ -n "$master" ] && kill -0 "$master" 2>/dev/null; then
		kill -TERM "$master" 2>/dev/null || true
		sleep 1
		kill -KILL "$master" 2>/dev/null || true
	fi
	[ -n "$silent" ] && kill "$silent" 2>/dev/null || true
	"$SRC/ci/ldap.sh" stop 2>/dev/null || true
}
trap cleanup EXIT INT TERM

LDAP_PORT=$("$SRC/ci/ldap.sh")

python3 -c '
import socket, sys, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen(16)
open(sys.argv[2], "w").write("ready\n")
held = []
while True:
    c, _ = s.accept()
    held.append(c)
    open(sys.argv[3], "w").write("%d\n" % len(held))
' "$SILENT" "$WORK/silent.ready" "$WORK/silent.accepted" &
silent=$!
waited=0
until [ -f "$WORK/silent.ready" ]; do
	waited=$((waited + 1))
	[ "$waited" -lt 100 ] || { echo "the silent listener did not come up" >&2; exit 1; }
	sleep 0.1
done

load=
[ -n "${QUIT_LOAD_MODULE:-}" ] && load="load_module $QUIT_LOAD_MODULE;"

base="/ou=people,dc=test,dc=local?uid?sub?(objectClass=inetOrgPerson);"

cat > "$WORK/conf/nginx.conf" <<CONF
$load
daemon on;
master_process on;
worker_processes 2;
pid $WORK/logs/nginx.pid;
error_log $WORK/logs/error.log info;
events { worker_connections 64; }
http {
    access_log off;
    client_body_temp_path $WORK/tmp;

    # far longer than a quit may take, so that a timer of this kind still
    # running is what holds the worker and not one that ran out
    auth_ldap_resolver 127.0.0.1:$DNS ipv6=off;
    auth_ldap_resolver_timeout 60s;

    # refused every time
    ldap_server nowhere {
        url ldap://127.0.0.1:$CLOSED$base
        require valid_user;
        reconnect_timeout 1s;
    }

    # there at the start, gone before the quit
    ldap_server lost {
        url ldap://127.0.0.1:$LDAP_PORT$base
        binddn "cn=admin,dc=test,dc=local";
        binddn_passwd secret;
        require valid_user;
        connections 2;
        reconnect_timeout 1s;
    }

    # a name nobody answers
    ldap_server unnamed {
        url ldap://directory.test:$CLOSED$base
        require valid_user;
        reconnect_timeout 1s;
    }

    # connected, and the first bind never answered
    ldap_server silent {
        url ldap://127.0.0.1:$SILENT$base
        require valid_user;
        bind_timeout 60s;
        reconnect_timeout 1s;
    }

    server {
        listen 127.0.0.1:$PORT;
        root $WORK/html;

        location = /lost.txt {
            auth_ldap "lost";
            auth_ldap_servers lost;
            alias $WORK/html/in.txt;
        }

        location = /open.txt {
            alias $WORK/html/in.txt;
        }
    }
}
CONF

"$NGINX" -p "$WORK" -c "$WORK/conf/nginx.conf"
master=$(cat "$WORK/logs/nginx.pid")

waited=0
until curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$PORT/open.txt"; do
	waited=$((waited + 1))
	[ "$waited" -lt 60 ] || { echo "nginx did not come up" >&2; exit 1; }
	sleep 1
done

# Wait for a state, never for a time.  Returns once the command succeeds,
# or fails after LIMIT tenths of a second.
#     within <command...>
within() {
	n=0
	until "$@"; do
		n=$((n + 1))
		[ "$n" -lt "$LIMIT" ] || return 1
		sleep 0.1
	done
	echo "  after $n tenths of a second"
}

workers() {
	pgrep -P "$master" 2>/dev/null | sort
}

echo "== the directory answers at first"
out=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -u alice:alicepw \
	"http://127.0.0.1:$PORT/lost.txt" || true)
echo "  $out"
[ "$out" = 200 ] || note "alice has to pass while the directory is there, got $out"

echo "== then it goes"
"$SRC/ci/ldap.sh" stop
seen() {
	grep -q "Can't contact LDAP server" "$WORK/logs/error.log" &&
		grep -q "Could not connect" "$WORK/logs/error.log" &&
		grep -q "while resolving, resolver: 127.0.0.1:$DNS" "$WORK/logs/error.log" &&
		[ -s "$WORK/silent.accepted" ]
}
# every kind of failure has to be under way before the quit, or the quit
# would prove nothing about it
within seen ||
	note "not every kind of failure showed in the error log"

echo "== a reload replaces the workers"
old=$(workers)
echo "  old: $(echo "$old" | tr '\n' ' ')"
# what nginx -s reload does; the process that would send it leaves its
# own pool to the operating system, and the sanitizers report that
kill -HUP "$master"
gone() {
	for w in $old; do
		kill -0 "$w" 2>/dev/null && return 1
	done
	return 0
}
if within gone; then
	echo "  new: $(workers | tr '\n' ' ')"
	[ "$(workers | grep -c .)" = 2 ] ||
		note "after the reload there are $(workers | grep -c .) workers, not 2"
else
	note "an old worker was still there 10 s after the reload: $(workers | tr '\n' ' ')"
fi

echo "== a quit ends nginx"
kill -QUIT "$master"
ended() {
	! kill -0 "$master" 2>/dev/null
}
within ended ||
	note "nginx was still there 10 s after the quit: $(workers | tr '\n' ' ')"

echo "== error log"
if grep -qE '\[(alert|emerg)\]' "$WORK/logs/error.log"; then
	note "alert or emerg in the error log"
	grep -E '\[(alert|emerg)\]' "$WORK/logs/error.log" | head -3 >&2
else
	echo "  clean"
fi

[ "$fail" -eq 0 ] || { echo "ci/quit.sh: failed" >&2; exit 1; }
echo "ci/quit.sh: ok"
