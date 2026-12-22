#!/bin/sh
#
# What one request leaves behind for the next.
#
# Every request through this module shares something with the ones before
# it: the LDAP connection it takes from the pool and the bind that
# connection last made, the server block and its cache entries, and within
# one request the context that walks the servers of a location and the rules
# of each.  ci/auth.sh asks who gets in; this asks whether the answer still
# holds when the same requests come in another order, over one connection or
# many, with the cache on and off, through one worker and through several,
# whether a change in the directory reaches an answer the cache holds within
# the time it is said to keep it, and what a request that gives up in the
# middle of a bind leaves on its connection.
#
# usage: ci/state.sh <nginx binary>
#
# STATE_PORT is the first of six ports this uses, STATE_LOAD_MODULE the
# path of ngx_http_auth_ldap_module.so for a loadable build, STATE_LOG_LEVEL
# raises the error log above info, and STATE_WRAP is a command nginx is
# started under, such as valgrind.  A wrapped nginx is one process, so the
# runs with several workers are left out then.

set -eu

NGINX=${1:?path to the nginx binary missing}
SRC=$(cd "$(dirname "$0")/.." && pwd)
WORK=${CI_WORK:-$SRC/ci-work}/state
BASE=${STATE_PORT:-18620}
PROXY=$((BASE + 5))

command -v curl > /dev/null || { echo "curl(1) is needed" >&2; exit 2; }
command -v python3 > /dev/null || { echo "python3 is needed" >&2; exit 2; }

rm -rf "$WORK"
mkdir -p "$WORK"

fail=0
checks=0
note() {
	echo "  $1" >&2
	fail=1
}

stop() {
	if [ -n "${wrapped:-}" ]; then
		kill -QUIT "$wrapped" 2>/dev/null || true
		# a wrapper writes its verdict when the process it watches is gone
		wait "$wrapped" 2>/dev/null || true
		wrapped=
	elif [ -n "${running:-}" ] && [ -f "$running/logs/nginx.pid" ]; then
		pid=$(cat "$running/logs/nginx.pid")
		kill -QUIT "$pid" 2>/dev/null || true
		# the next run may reuse nothing of this one, the port least of all
		waited=0
		while kill -0 "$pid" 2>/dev/null; do
			waited=$((waited + 1))
			if [ "$waited" -ge 300 ]; then
				note "nginx did not shut down within 30 s"
				kill -TERM "$pid" 2>/dev/null || true
				break
			fi
			sleep 0.1
		done
	fi
	running=
}

cleanup() {
	stop
	[ -n "${holder:-}" ] && kill "$holder" 2>/dev/null || true
	"$SRC/ci/ldap.sh" stop 2>/dev/null || true
}
trap cleanup EXIT INT TERM

LDAP_PORT=$("$SRC/ci/ldap.sh")
LDAP=ldap://127.0.0.1:$LDAP_PORT
ADMIN="-x -H $LDAP -D cn=admin,dc=test,dc=local -w secret"

# A second group and a member of both, so that a rule that holds for one
# group can be told from a rule that holds for two.  bob is in ops and not
# in staff, alice the other way round, dave in both.  erin and frank are in
# staff for the checks on the cache, which change them.
# shellcheck disable=SC2086
ldapadd $ADMIN > "$WORK/ldapadd.log" 2>&1 <<'LDIF' ||
dn: uid=dave,ou=people,dc=test,dc=local
objectClass: inetOrgPerson
uid: dave
cn: Dave
sn: Dave
userPassword: davepw

dn: uid=erin,ou=people,dc=test,dc=local
objectClass: inetOrgPerson
uid: erin
cn: Erin
sn: Erin
userPassword: erinpw

dn: uid=frank,ou=people,dc=test,dc=local
objectClass: inetOrgPerson
uid: frank
cn: Frank
sn: Frank
userPassword: frankpw

dn: cn=ops,ou=groups,dc=test,dc=local
objectClass: groupOfNames
cn: ops
member: uid=bob,ou=people,dc=test,dc=local
member: uid=dave,ou=people,dc=test,dc=local
LDIF
	{ echo "the directory could not be extended" >&2; cat "$WORK/ldapadd.log" >&2; exit 1; }

modify() {
	# shellcheck disable=SC2086
	ldapmodify $ADMIN > "$WORK/ldapmodify.log" 2>&1 ||
		{ echo "the directory could not be changed" >&2; cat "$WORK/ldapmodify.log" >&2; exit 1; }
}

modify <<'LDIF'
dn: cn=staff,ou=groups,dc=test,dc=local
changetype: modify
add: member
member: uid=dave,ou=people,dc=test,dc=local
member: uid=erin,ou=people,dc=test,dc=local
member: uid=frank,ou=people,dc=test,dc=local
LDIF

load=
[ -n "${STATE_LOAD_MODULE:-}" ] && load="load_module $STATE_LOAD_MODULE;"

if [ -n "${STATE_WRAP:-}" ]; then
	TMO=${STATE_TMO:-30}
else
	TMO=${STATE_TMO:-5}
fi

# The expiration the cache runs with, in seconds.  Short, because the
# checks below wait it out, and long enough that a request under valgrind
# still lands inside it.
EXPIRE=3

ms() {
	python3 -c 'import time; print(int(time.time() * 1000))'
}

# Write the configuration of one run and start it.
#     start <name> <port> <cache on|off> <workers>
start() {
	name=$1 port=$2 cache=$3 workers=$4
	dir=$WORK/$name
	mkdir -p "$dir/conf" "$dir/logs" "$dir/html"
	echo in > "$dir/html/in.txt"
	chmod 644 "$dir/html/in.txt"

	if [ -n "${STATE_WRAP:-}" ]; then
		processes="daemon off;
master_process off;"
	else
		processes="daemon on;
master_process on;"
	fi

	# with several workers each one listens on a socket of its own and the
	# kernel spreads the connections over them; without it one worker
	# that is awake takes them all
	listen="127.0.0.1:$port"
	[ "$workers" -gt 1 ] && listen="$listen reuseport"

	url="url $LDAP/ou=people,dc=test,dc=local?uid?sub?(objectClass=inetOrgPerson);"
	bind='binddn "cn=admin,dc=test,dc=local"; binddn_passwd secret;'

	cat > "$dir/conf/nginx.conf" <<CONF
$load
$processes
worker_processes $workers;
pid $dir/logs/nginx.pid;
error_log $dir/logs/error.log ${STATE_LOG_LEVEL:-info};
events { worker_connections 64; }
http {
    access_log off;
    client_body_temp_path $dir/tmp;

    auth_ldap_cache_enabled $cache;
    auth_ldap_cache_expiration_time ${EXPIRE}s;
    auth_ldap_cache_size 1k;

    # the login name goes into the DN that is bound, with no search and no
    # bind DN of its own: the connection binds anonymously in between
    ldap_server vardn {
        $url
        require valid_user "uid=\$remote_user,ou=people,dc=test,dc=local";
        connections 2;
    }

    # the same with a bind DN, which the connection has to return to
    ldap_server vardnbind {
        $url
        $bind
        require valid_user "uid=\$remote_user,ou=people,dc=test,dc=local";
        connections 2;
    }

    ldap_server staff {
        $url
        $bind
        group_attribute member;
        group_attribute_is_dn on;
        satisfy all;
        require valid_user;
        require group "cn=staff,ou=groups,dc=test,dc=local";
        connections 2;
    }

    ldap_server anyone {
        $url
        $bind
        require valid_user;
        connections 2;
    }

    # two groups, both required: the second one is asked with what the
    # first one found still lying in the request
    ldap_server bothgroups {
        $url
        $bind
        group_attribute member;
        group_attribute_is_dn on;
        satisfy all;
        require valid_user;
        require group "cn=staff,ou=groups,dc=test,dc=local";
        require group "cn=ops,ou=groups,dc=test,dc=local";
        connections 2;
    }

    # attributes of the user entry and a group search after it, whose own
    # entry must not take their place
    ldap_server attrgroup {
        $url
        $bind
        user_attributes mail;
        group_attribute member;
        group_attribute_is_dn on;
        satisfy all;
        require valid_user;
        require group "cn=staff,ou=groups,dc=test,dc=local";
        connections 2;
    }

    server {
        listen $listen;
        root $dir/html;
        add_header X-Worker \$pid always;

        location = /vardn.txt {
            auth_ldap "vardn";
            auth_ldap_servers vardn;
            alias $dir/html/in.txt;
        }

        location = /vardnbind.txt {
            auth_ldap "vardnbind";
            auth_ldap_servers vardnbind;
            alias $dir/html/in.txt;
        }

        location = /staff.txt {
            auth_ldap "staff";
            auth_ldap_servers staff;
            alias $dir/html/in.txt;
        }

        location = /anyone.txt {
            auth_ldap "anyone";
            auth_ldap_servers anyone;
            alias $dir/html/in.txt;
        }

        location = /bothgroups.txt {
            auth_ldap "bothgroups";
            auth_ldap_servers bothgroups;
            alias $dir/html/in.txt;
        }

        # the first server refuses after its group search found an entry,
        # the second one searches for the user afterwards
        location = /bothgroups-anyone.txt {
            auth_ldap "bothgroups, then anyone";
            auth_ldap_servers bothgroups anyone;
            alias $dir/html/in.txt;
        }

        location = /attrgroup.txt {
            auth_ldap "attrgroup";
            auth_ldap_servers attrgroup;
            add_header X-Worker \$pid always;
            add_header X-Mail "[\$ldap_attr_mail]" always;
            alias $dir/html/in.txt;
        }

        # the first server reads attributes and refuses, the second one
        # reads none and lets the request in
        location = /attrgroup-anyone.txt {
            auth_ldap "attrgroup, then anyone";
            auth_ldap_servers attrgroup anyone;
            add_header X-Worker \$pid always;
            add_header X-Mail "[\$ldap_attr_mail]" always;
            alias $dir/html/in.txt;
        }

        location = /open.txt {
        }
    }
}
CONF

	if [ -n "${STATE_WRAP:-}" ]; then
		# word splitting is the point: STATE_WRAP is a command with its
		# options
		# shellcheck disable=SC2086
		$STATE_WRAP "$NGINX" -p "$dir" -c "$dir/conf/nginx.conf" &
		wrapped=$!
	else
		"$NGINX" -p "$dir" -c "$dir/conf/nginx.conf"
	fi
	running=$dir

	waited=0
	until curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$port/open.txt"; do
		waited=$((waited + 1))
		[ "$waited" -lt 120 ] || { echo "nginx did not come up" >&2; exit 1; }
		sleep 1
	done
	: > "$dir/workers"
	PORT=$port
}


# One request on a connection of its own.
#     want <code> <label> <user:password> <path> [curl options]
want() {
	expect=$1 label=$2 cred=$3 path=$4
	shift 4
	got=$(curl -s -D "$running/head" -o /dev/null -w '%{http_code}' \
		--max-time "$TMO" -u "$cred" "$@" "http://127.0.0.1:$PORT$path" ||
		true)
	# curl writes 000 itself when there was no answer
	: "${got:=000}"
	tr -d '\r' < "$running/head" | sed -n 's/^X-Worker: //p' >> "$running/workers"
	checks=$((checks + 1))
	if [ "$got" != "$expect" ]; then
		note "$label: $path as ${cred%%:*} answered $got, not $expect"
	fi
}

# The header a request was answered with, for a check of its value.
header() {
	tr -d '\r' < "$running/head" | sed -n "s/^$1: //p"
}

# The same requests in the order ci/auth.sh found to go wrong, the other
# way round, and mixed with requests that have to be refused.
sequence() {
	checks=0
	round=1
	while [ "$round" -le 3 ]; do
		# /vardn.txt -> 200, /staff.txt -> 200, /vardn.txt -> 401 was
		# the case ci/auth.sh wrote down
		want 200 "the order that went wrong, 1" alice:alicepw /vardn.txt
		want 200 "the order that went wrong, 2" alice:alicepw /staff.txt
		want 200 "the order that went wrong, 3" alice:alicepw /vardn.txt

		want 200 "the other way round, 1" alice:alicepw /staff.txt
		want 200 "the other way round, 2" alice:alicepw /vardn.txt
		want 200 "the other way round, 3" alice:alicepw /staff.txt
		want 200 "a bind DN to return to" alice:alicepw /vardnbind.txt
		want 200 "after the one with a bind DN" alice:alicepw /vardn.txt

		# a refusal in between leaves nothing behind, and a pass that is
		# cached is not a pass for another password
		want 401 "the wrong password, built DN" alice:wrongpw /vardn.txt
		want 401 "the wrong password, searched DN" alice:wrongpw /staff.txt
		want 401 "the wrong password, built DN and a bind DN" alice:wrongpw /vardnbind.txt
		want 200 "after a refusal" alice:alicepw /vardn.txt
		want 200 "after a refusal, searched" alice:alicepw /staff.txt
		want 401 "the wrong password after a pass" alice:wrongpw /vardn.txt
		want 401 "the wrong password after a cached pass" alice:wrongpw /staff.txt

		# another user in between: the DN one login built is not the DN
		# of the next
		want 401 "outside the group" bob:bobpw /staff.txt
		want 200 "another user, built DN" bob:bobpw /vardn.txt
		want 200 "after another user" alice:alicepw /vardn.txt
		want 401 "the password of another user" alice:bobpw /vardn.txt

		want 401 "in the first of two groups only" alice:alicepw /bothgroups.txt
		want 401 "in the second of two groups only" bob:bobpw /bothgroups.txt
		want 200 "in both groups" dave:davepw /bothgroups.txt
		want 200 "refused by the first server, let in by the second" \
			alice:alicepw /bothgroups-anyone.txt

		want 200 "attributes and a group" alice:alicepw /attrgroup.txt
		[ "$(header X-Mail)" = "[alice@test.local]" ] ||
			note "the group search took the attributes of the user entry: X-Mail $(header X-Mail)"
		want 200 "attributes of a server that refused" bob:bobpw /attrgroup-anyone.txt
		[ "$(header X-Mail)" = "[]" ] ||
			note "a server that refused handed on the attributes it read: X-Mail $(header X-Mail)"
		round=$((round + 1))
	done

	# One client connection for all of them.  curl keeps the connection
	# across --next, and num_connects says whether it did.
	out=$(curl -s --max-time "$TMO" \
		-o /dev/null -w '%{http_code} %{num_connects}\n' -u alice:alicepw "http://127.0.0.1:$PORT/vardn.txt" --next \
		-o /dev/null -w '%{http_code} %{num_connects}\n' -u alice:alicepw "http://127.0.0.1:$PORT/staff.txt" --next \
		-o /dev/null -w '%{http_code} %{num_connects}\n' -u alice:alicepw "http://127.0.0.1:$PORT/vardn.txt" --next \
		-o /dev/null -w '%{http_code} %{num_connects}\n' -u alice:wrongpw "http://127.0.0.1:$PORT/vardn.txt" --next \
		-o /dev/null -w '%{http_code} %{num_connects}\n' -u alice:alicepw "http://127.0.0.1:$PORT/vardnbind.txt" --next \
		-o /dev/null -w '%{http_code} %{num_connects}\n' -u alice:wrongpw "http://127.0.0.1:$PORT/staff.txt" --next \
		-o /dev/null -w '%{http_code} %{num_connects}\n' -u bob:bobpw "http://127.0.0.1:$PORT/vardn.txt" --next \
		-o /dev/null -w '%{http_code} %{num_connects}\n' -u alice:alicepw "http://127.0.0.1:$PORT/vardn.txt" ||
		true)
	codes=$(echo "$out" | awk '{ printf "%s ", $1 }')
	connects=$(echo "$out" | awk '{ n += $2 } END { print n + 0 }')
	echo "  $checks requests, each on a connection of its own"
	echo "  one connection: $codes($connects connect)"
	[ "$codes" = "200 200 200 401 200 401 200 200 " ] ||
		note "over one connection the answers were $codes"
	[ "$connects" = 1 ] ||
		note "curl made $connects connections, so the connection was not kept"
}

# Has a changed directory reached the answer once the cache entry made
# before the change has run out?  The last request it sends is the one that
# found the directory changed, so with one worker it was asked live and
# wrote what it found; LAST is when it started.
#     until_answer <code> <label> <user:password> <since ms>
until_answer() {
	expect=$1 label=$2 cred=$3 since=$4
	deadline=$(($(ms) + EXPIRE * 1000 + 2000))
	while :; do
		LAST=$(ms)
		got=$(curl -s -o /dev/null -w '%{http_code}' --max-time "$TMO" \
			-u "$cred" "http://127.0.0.1:$PORT/staff.txt" || true)
		: "${got:=000}"
		[ "$got" = "$expect" ] && break
		if [ "$(ms)" -gt "$deadline" ]; then
			note "$label: still $got $(($(ms) - since)) ms after the change, the cache keeps ${EXPIRE}s"
			return
		fi
		sleep 0.2
	done
	echo "  $label: $expect after $(($(ms) - since)) ms"
}

# The answer to a request whose entry was written no earlier than <t0>: if
# the request was over before the entry could run out, it has to be the
# cached one.  That is what shows the cache was in play at all, and it is
# judged only where one worker answers, since every worker keeps a cache of
# its own.
#     cached <code> <label> <user:password> <t0 ms>
cached() {
	expect=$1 label=$2 cred=$3 t0=$4
	got=$(curl -s -o /dev/null -w '%{http_code}' --max-time "$TMO" \
		-u "$cred" "http://127.0.0.1:$PORT/staff.txt" || true)
	: "${got:=000}"
	age=$(($(ms) - t0))
	if [ "$age" -ge $((EXPIRE * 1000)) ]; then
		echo "  $label: not judged, $age ms had passed"
	elif [ "$got" != "$expect" ]; then
		note "$label: $got while the cached $expect was $age ms old"
	else
		echo "  $label: $got from the cache, $age ms old"
	fi
}

password() {
	modify <<LDIF
dn: uid=$1,ou=people,dc=test,dc=local
changetype: modify
replace: userPassword
userPassword: $2
LDIF
}

member() {
	modify <<LDIF
dn: cn=staff,ou=groups,dc=test,dc=local
changetype: modify
$1: member
member: uid=$2,ou=people,dc=test,dc=local
LDIF
}

# What a change in the directory does to an answer the cache holds.  erin
# and frank are used here and nowhere else, so the first request of each
# part is asked live and the entry it writes is no older than that request.
#     window <1 where one worker answers, 0 otherwise>
window() {
	one=$1

	echo "  -- a member who is taken out of the group"
	t0=$(ms)
	want 200 "a member" erin:erinpw /staff.txt
	member delete erin
	changed=$(ms)
	[ "$one" = 1 ] && cached 200 "taken out, the pass is still cached" erin:erinpw "$t0"
	until_answer 401 "taken out, refused" erin:erinpw "$changed"

	echo "  -- and put back"
	t0=$LAST
	member add erin
	changed=$(ms)
	[ "$one" = 1 ] && cached 401 "put back, the refusal is still cached" erin:erinpw "$t0"
	until_answer 200 "put back, let in" erin:erinpw "$changed"

	echo "  -- a password that is changed"
	t0=$(ms)
	want 200 "the old password" frank:frankpw /staff.txt
	password frank frankpw2
	changed=$(ms)
	want 200 "the new password, at once" frank:frankpw2 /staff.txt
	[ "$one" = 1 ] && cached 200 "the old password, still cached" frank:frankpw "$t0"
	until_answer 401 "the old password, refused" frank:frankpw "$changed"
	want 200 "the new password, still" frank:frankpw2 /staff.txt

	echo "  -- a refused password that becomes the password"
	t0=$(ms)
	want 401 "not yet the password" frank:frankpw3 /staff.txt
	password frank frankpw3
	changed=$(ms)
	[ "$one" = 1 ] && cached 401 "the refusal is still cached" frank:frankpw3 "$t0"
	until_answer 200 "now the password, let in" frank:frankpw3 "$changed"
	until_answer 401 "the one before, refused" frank:frankpw2 "$changed"

	# as it was, for the next run
	password frank frankpw
}

# One run of the requests above, and a look at what it wrote.
#     run <name> <port> <cache> <workers>
run() {
	echo "== cache $3, $4 worker(s)"
	start "$@"
	sequence
	if [ "$3" = on ]; then
		window "$([ "$4" = 1 ] && echo 1 || echo 0)"
	fi
	n=$(sort -u "$running/workers" | grep -c . || true)
	echo "  answered by $n worker(s)"
	if [ "$4" -gt 1 ] && [ "$n" -lt 2 ]; then
		note "with $4 workers only $n of them answered, so this was one worker"
	fi
	log=$running/logs/error.log
	stop
	if grep -qE '\[(alert|emerg)\]' "$log"; then
		note "alert or emerg in the error log"
		grep -E '\[(alert|emerg)\]' "$log" | head -3 >&2
	fi
	if grep -q "Invalid DN syntax" "$log"; then
		note "the directory was sent something that is not a DN"
	fi
	if grep -q "Authentication timed out" "$log"; then
		note "a request timed out waiting for the directory"
	fi
}

run cache-off-1 "$BASE" off 1
run cache-on-1 $((BASE + 1)) on 1
if [ -n "${STATE_WRAP:-}" ]; then
	echo "== several workers: left out, a wrapped nginx is one process"
else
	run cache-off-4 $((BASE + 2)) off 4
	run cache-on-4 $((BASE + 3)) on 4
fi

echo "== a request that gave up in the middle of the bind of its user"
# The proxy holds the answer to the user bind until nginx has answered the
# request, which it does when request_timeout runs out.  The connection
# that bind went over is then bound as that user, once the answer arrives.
# The next request may search over it only if it was bound back first; a
# connection that cannot say how it is bound has to be closed and made
# again.
dir=$WORK/held
mkdir -p "$dir/conf" "$dir/logs" "$dir/html"
echo in > "$dir/html/in.txt"
chmod 644 "$dir/html/in.txt"
rm -f "$dir/ready"
HELD_TIMEOUT=3s
[ -n "${STATE_WRAP:-}" ] && HELD_TIMEOUT=10s
python3 "$SRC/ci/ldap-hold.py" "$PROXY" "$LDAP_PORT" $((BASE + 4)) /held.txt \
	"cn=admin,dc=test,dc=local" alice:alicepw "$dir/ready" > "$dir/hold.out" &
holder=$!
waited=0
until [ -f "$dir/ready" ]; do
	waited=$((waited + 1))
	[ "$waited" -lt 100 ] || { echo "the proxy did not come up" >&2; exit 1; }
	sleep 0.1
done

if [ -n "${STATE_WRAP:-}" ]; then
	processes="daemon off;
master_process off;"
else
	processes="daemon on;
master_process on;"
fi
cat > "$dir/conf/nginx.conf" <<CONF
$load
$processes
worker_processes 1;
pid $dir/logs/nginx.pid;
error_log $dir/logs/error.log ${STATE_LOG_LEVEL:-info};
events { worker_connections 64; }
http {
    access_log off;
    client_body_temp_path $dir/tmp;

    ldap_server held {
        url ldap://127.0.0.1:$PROXY/ou=people,dc=test,dc=local?uid?sub?(objectClass=inetOrgPerson);
        binddn "cn=admin,dc=test,dc=local";
        binddn_passwd secret;
        require valid_user;
        connections 1;
        request_timeout $HELD_TIMEOUT;
        reconnect_timeout 500ms;
    }

    server {
        listen 127.0.0.1:$((BASE + 4));
        root $dir/html;

        location = /held.txt {
            auth_ldap "held";
            auth_ldap_servers held;
            alias $dir/html/in.txt;
        }
    }
}
CONF
if [ -n "${STATE_WRAP:-}" ]; then
	# shellcheck disable=SC2086
	$STATE_WRAP "$NGINX" -p "$dir" -c "$dir/conf/nginx.conf" &
	wrapped=$!
else
	"$NGINX" -p "$dir" -c "$dir/conf/nginx.conf"
fi
running=$dir

# the proxy prints its line and stays, so that nginx can be stopped while
# its directory is still there
waited=0
until grep -q '^first=' "$dir/hold.out" 2>/dev/null; do
	kill -0 "$holder" 2>/dev/null || break
	waited=$((waited + 1))
	[ "$waited" -lt 1200 ] || break
	sleep 0.1
done
out=$(cat "$dir/hold.out")
echo "  $out"
case $out in
*"held=1"*) ;;
*) note "the proxy never saw the bind of the user, so nothing was held" ;;
esac
case $out in
*"first=500"*) ;;
*) note "the request whose bind was held has to time out with 500: $out" ;;
esac
case $out in
*"second=200"*) ;;
*) note "the request after it has to be let in: $out" ;;
esac
case $out in
*"search_as=cn=admin,dc=test,dc=local") ;;
*) note "the next search went out bound as somebody else than the bind DN: $out" ;;
esac
stop
kill "$holder" 2>/dev/null || true
wait "$holder" 2>/dev/null || true
holder=
if grep -qE '\[(alert|emerg)\]' "$dir/logs/error.log"; then
	note "alert or emerg in the error log"
	grep -E '\[(alert|emerg)\]' "$dir/logs/error.log" | head -3 >&2
fi

[ "$fail" -eq 0 ] || { echo "ci/state.sh: failed" >&2; exit 1; }
echo "ci/state.sh: ok"
