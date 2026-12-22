#!/usr/bin/env python3
#
# Stand between nginx and slapd, and hold back the answer to a user bind
# until the request that asked for it has given up.
#
# A request that runs into its request_timeout in the middle of an
# operation leaves the LDAP connection with that operation still running.
# When the operation was the bind of the user, the directory answers it a
# moment later and the connection is then bound as that user, not as the
# bind DN; the next request that takes it searches with the rights of
# somebody else.  Slowness of the directory is the whole of the trigger, and
# this is the slowness, made exact: the answer is held until nginx has
# answered the request, and nothing is timed against anything.
#
# What is judged is what nginx sends, not what it gets: for every search
# the proxy notes the DN of the last bind that went over the same
# connection before it.
#
# usage: ci/ldap-hold.py <listen port> <slapd port> <nginx port> <path>
#                        <bind dn> <user:password> <ready file>
#
# Prints one line, "first=<code> held=<0|1> second=<code> search_as=<dn>",
# and goes on proxying until it is killed; the caller judges the values.

import base64
import http.client
import selectors
import socket
import sys
import threading
import time

LISTEN, SLAPD, NGINX = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
PATH, BINDDN, CRED, READY = sys.argv[4], sys.argv[5], sys.argv[6], sys.argv[7]

BIND_REQUEST = 0x60
SEARCH_REQUEST = 0x63


def ber_length(buf, i):
    """The length that starts at buf[i] and the index behind it, or None."""
    if i >= len(buf):
        return None
    b = buf[i]
    if b < 0x80:
        return b, i + 1
    n = b & 0x7F
    if i + 1 + n > len(buf):
        return None
    return int.from_bytes(buf[i + 1:i + 1 + n], "big"), i + 1 + n


def messages(buf):
    """Cut the complete LDAP messages off the front of buf."""
    out = []
    while len(buf) >= 2:
        got = ber_length(buf, 1)
        if got is None:
            break
        length, start = got
        if len(buf) < start + length:
            break
        out.append(bytes(buf[:start + length]))
        del buf[:start + length]
    return out


def operation(msg):
    """The protocol operation of a message and, for a bind, its DN."""
    _, i = ber_length(msg, 1)          # LDAPMessage
    length, i = ber_length(msg, i + 1)  # messageID
    i += length
    op = msg[i]
    if op != BIND_REQUEST:
        return op, None
    _, i = ber_length(msg, i + 1)       # BindRequest
    length, i = ber_length(msg, i + 1)  # version
    i += length
    length, i = ber_length(msg, i + 1)  # name
    return op, msg[i:i + length].decode("utf-8", "replace")


class Pair:
    def __init__(self, down, up):
        self.down = down        # nginx
        self.up = up            # slapd
        self.parse = bytearray()
        self.last_bind = None
        self.holding = False
        self.held = bytearray()


lock = threading.Lock()
pairs = []
searches = []                  # the DN each search went out bound as
state = {"armed": True, "held": 0, "release": False}
sel = selectors.DefaultSelector()


def close(pair):
    # both ends of a pair can report in one turn of the selector
    if pair not in pairs:
        return
    for s in (pair.down, pair.up):
        try:
            sel.unregister(s)
        except (KeyError, ValueError):
            pass
        s.close()
    pair.holding = False
    pair.held.clear()
    pairs.remove(pair)


def pump():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", LISTEN))
    listener.listen(8)
    sel.register(listener, selectors.EVENT_READ, None)
    with open(READY, "w") as f:
        f.write("ready\n")

    while True:
        for key, _ in sel.select(timeout=0.05):
            if key.data is None:
                down, _ = listener.accept()
                up = socket.create_connection(("127.0.0.1", SLAPD))
                pair = Pair(down, up)
                with lock:
                    pairs.append(pair)
                sel.register(down, selectors.EVENT_READ, (pair, "down"))
                sel.register(up, selectors.EVENT_READ, (pair, "up"))
                continue

            pair, side = key.data
            if pair not in pairs:
                continue
            try:
                data = key.fileobj.recv(65536)
            except OSError:
                data = b""
            with lock:
                if not data:
                    close(pair)
                    continue
                if side == "up":
                    if pair.holding:
                        pair.held += data
                    else:
                        pair.down.sendall(data)
                    continue
                pair.parse += data
                for msg in messages(pair.parse):
                    op, dn = operation(msg)
                    if op == BIND_REQUEST:
                        pair.last_bind = dn
                        if state["armed"] and dn != BINDDN:
                            state["armed"] = False
                            state["held"] = 1
                            pair.holding = True
                    elif op == SEARCH_REQUEST:
                        searches.append(pair.last_bind)
                    pair.up.sendall(msg)

        with lock:
            if state["release"]:
                state["release"] = False
                for pair in pairs:
                    if pair.holding:
                        pair.holding = False
                        pair.down.sendall(bytes(pair.held))
                        pair.held.clear()


def get():
    conn = http.client.HTTPConnection("127.0.0.1", NGINX, timeout=120)
    auth = base64.b64encode(CRED.encode()).decode()
    try:
        conn.request("GET", PATH, headers={"Authorization": "Basic " + auth})
        return conn.getresponse().status
    except OSError:
        return 0
    finally:
        conn.close()


threading.Thread(target=pump, daemon=True).start()

# nginx is started by the caller once this is listening; wait for it
deadline = time.monotonic() + 120
while True:
    try:
        socket.create_connection(("127.0.0.1", NGINX), timeout=2).close()
        break
    except OSError:
        if time.monotonic() > deadline:
            print("nginx did not come up", file=sys.stderr)
            sys.exit(1)
        time.sleep(0.2)

first = get()
with lock:
    held = state["held"]
    state["release"] = True
    mark = len(searches)

# the answer goes out on the pump's next turn; the second request is only
# sent once there is nothing held any more
deadline = time.monotonic() + 10
while True:
    with lock:
        if not state["release"]:
            break
    if time.monotonic() > deadline:
        break
    time.sleep(0.05)

second = get()
with lock:
    after = searches[mark:]

print("first=%d held=%d second=%d search_as=%s"
      % (first, held, second, after[0] if after else "-"), flush=True)

# The proxy stays until it is killed.  Gone, it would be a directory nginx
# cannot reach, and nginx then keeps reconnecting instead of shutting down.
threading.Event().wait()
