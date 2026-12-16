#!/ usr / bin / env python3
"""Minimal fake LDAP directory for the auth-backend unit test.

Speaks just enough LDAPv3 (BER over TCP) for libldap: simple binds,
subtree searches returning at most one entry, and unbinds. One user
exists (uid=alice, password "wonderland"); the service bind is
cn=alldav,dc=example,dc=org / "svc-secret". Anything else gets
invalidCredentials. Prints "LISTENING <port>" on stdout once bound,
then serves until killed. Test fixture only - not a directory server.
"""
import socket
import threading

USER_DN = "uid=alice,ou=people,dc=example,dc=org"
USER_PASSWORD = "wonderland"
SVC_DN = "cn=alldav,dc=example,dc=org"
SVC_PASSWORD = "svc-secret"


def ber_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def ber(tag, content):
    return bytes([tag]) + ber_len(len(content)) + content


def ber_int(value):
    nbytes = max(1, (value.bit_length() + 8) // 8)
    return ber(0x02, value.to_bytes(nbytes, "big", signed=True))


def ber_read(buf, pos):
    """Return (tag, content_start, content_end)."""
    tag = buf[pos]
    pos += 1
    first = buf[pos]
    pos += 1
    if first & 0x80:
        n = first & 0x7F
        length = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    else:
        length = first
    return tag, pos, pos + length


def read_message(conn):
    """Read one LDAPMessage; return (message_id, op_tag, op_content)."""
    buf = b""
    while len(buf) < 2:
        chunk = conn.recv(4096)
        if not chunk:
            return None
        buf += chunk
    if buf[0] != 0x30:
        return None
    first_len = buf[1]
    if first_len & 0x80:
        n = first_len & 0x7F
        while len(buf) < 2 + n:
            chunk = conn.recv(4096)
            if not chunk:
                return None
            buf += chunk
        total = 2 + n + int.from_bytes(buf[2:2 + n], "big")
    else:
        total = 2 + first_len
    while len(buf) < total:
        chunk = conn.recv(65536)
        if not chunk:
            return None
        buf += chunk
    buf = buf[:total]
    _, p, _ = ber_read(buf, 0)
    _, p, mid_end = ber_read(buf, p)
    message_id = int.from_bytes(buf[p:mid_end], "big")
    tag, cstart, cend = ber_read(buf, mid_end)
    return message_id, tag, buf[cstart:cend]


def ldap_result(app_tag, mid, code):
    body = ber(0x0A, bytes([code])) + ber(0x04, b"") + ber(0x04, b"")
    return ber(0x30, ber_int(mid) + ber(app_tag, body))


def handle_bind(mid, content):
#BindRequest : [APPLICATION 0] version, name, authentication
    _, _, p = ber_read(content, 0)          # version
    _, p, name_end = ber_read(content, p)   # name
    name = content[p:name_end].decode("utf-8", "replace")
    tag, p, p_end = ber_read(content, name_end)
    if p > len(content):
        return ldap_result(0x61, mid, 48)
    if tag != 0x80:                          # simple is [0] primitive
        return ldap_result(0x61, mid, 48)    # inappropriateAuthentication
    password = content[p:p_end].decode("utf-8", "replace")
#error -mapping probes: special passwords yield specific codes
    if password == "nosuchobject":
        return ldap_result(0x61, mid, 32)  # noSuchObject
    if password == "badnsyntax":
        return ldap_result(0x61, mid, 34)  # invalidDNSyntax
    if password == "serverdown":
        return ldap_result(0x61, mid, 81)  # serverDown
    ok = (name == USER_DN and password == USER_PASSWORD) or \
         (name == SVC_DN and password == SVC_PASSWORD) or \
         (name == "" and password == "")
    return ldap_result(0x61, mid, 0 if ok else 49)  # 49 invalidCredentials


def handle_search(mid, content):
#SearchRequest fields before the filter : baseObject, scope,
#derefAliases, sizeLimit, timeLimit, typesOnly.
    _, p, base_end = ber_read(content, 0)
    base = content[p:base_end].decode("utf-8", "replace")
    p = base_end
    for _ in range(5):
        _, _, p = ber_read(content, p)
#Present filter : [APPLICATION 8] constructed wrapping the
#assertion value OCTET STRING; equalityMatch in the auth
#backend arrives as(uid = <user>) which encodes the value in
#the same slot.Accept if the value names our user and the
#search base covers the user entry.
    _, p, fend = ber_read(content, p)
    inner = content[p:fend]
    out = b""

    def entry(attrs):
        return ber(0x30, ber_int(mid) + ber(0x64, ber(0x04, USER_DN.encode()) + attrs))

    def uid_attr(value):
        return ber(0x30, ber(0x04, b"uid") + ber(0x31, ber(0x04, value)))

#marker - driven shapes for backend edge coverage; each marker is
#a substring the test puts in the searched login name
    if b"multi" in inner:
        e = entry(uid_attr(b"alice"))
        out += e + e  # ambiguous: two hits for one filter
    elif b"nouidattr" in inner:
        out += entry(ber(0x30, b""))  # entry with no attributes at all
    elif b"emptyuid" in inner:
        out += entry(uid_attr(b""))
    elif b"alice" in inner and ("dc=example,dc=org" in base or base == ""):
        attr = ber(0x30, ber(0x04, b"uid") + ber(0x31, ber(0x04, b"alice")))
        entry = ber(0x64, ber(0x04, USER_DN.encode()) + ber(0x30, attr))
        out += ber(0x30, ber_int(mid) + entry)
    out += ldap_result(0x65, mid, 0)  # SearchResultDone, success
    return out


def handle_conn(conn):
    try:
        while True:
            msg = read_message(conn)
            if msg is None:
                return
            mid, tag, content = msg
            if tag == 0x60:      # BindRequest
                conn.sendall(handle_bind(mid, content))
            elif tag == 0x63:    # SearchRequest
                conn.sendall(handle_search(mid, content))
            elif tag == 0x77:    # ExtendedRequest (whoami)
                body = (ber(0x0A, b"\x00") + ber(0x04, b"") + ber(0x04, b"")
                        + ber(0x8B, b"dn:cn=alldav,dc=example,dc=org"))
                conn.sendall(ber(0x30, ber_int(mid) + ber(0x78, body)))
            elif tag == 0x42:    # UnbindRequest [APPLICATION 2]
                return
            else:
                return
    except (ConnectionResetError, BrokenPipeError, OSError):
        return
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    print("LISTENING %d" % srv.getsockname()[1], flush=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_conn, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
