"""A small DNS client: ordinary queries and AXFR, standard library only."""

import ipaddress
import secrets
import socket
import struct
import time

TYPES = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "HINFO": 13, "MX": 15,
    "TXT": 16, "RP": 17, "AFSDB": 18, "AAAA": 28, "SRV": 33, "NAPTR": 35,
    "DS": 43, "RRSIG": 46, "NSEC": 47, "DNSKEY": 48, "AXFR": 252, "CAA": 257,
}
TYPE_NAMES = {v: k for k, v in TYPES.items()}
RCODES = {1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED", 9: "NOTAUTH"}
MAX_RECORDS = 200_000


class DNSError(Exception):
    pass


def encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        try:
            raw = label.encode("idna")
        except UnicodeError as exc:
            raise DNSError(f"bad name: {name!r}") from exc
        if len(raw) > 63:
            raise DNSError(f"label too long in {name!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\0"


def _text(raw, special=""):
    """Render bytes from the wire as printable ASCII."""
    out = []
    for b in raw:
        ch = chr(b)
        if ch in special or ch == "\\":
            out.append("\\" + ch)
        elif 32 <= b < 127:
            out.append(ch)
        else:
            out.append(f"\\{b:03d}")
    return "".join(out)


def read_name(msg, pos):
    """Return (name, position after it), following compression pointers."""
    labels, end, lowest = [], None, pos
    while True:
        length = msg[pos]
        if length & 0xC0 == 0xC0:
            target = ((length & 0x3F) << 8) | msg[pos + 1]
            if end is None:
                end = pos + 2
            # pointers must go strictly backwards, which rules out loops
            if target >= lowest:
                raise DNSError("bad compression pointer")
            pos = lowest = target
        elif length & 0xC0:
            raise DNSError("unsupported label type")
        elif length == 0:
            return ".".join(labels) + ".", (pos + 1 if end is None else end)
        else:
            labels.append(_text(msg[pos + 1:pos + 1 + length], special="."))
            pos += 1 + length


def _strings(data):
    pos, out = 0, []
    while pos < len(data):
        n = data[pos]
        out.append('"' + _text(data[pos + 1:pos + 1 + n], special='"') + '"')
        pos += 1 + n
    return out


def decode_rdata(rtype, msg, start, length):
    data = msg[start:start + length]
    name = TYPE_NAMES.get(rtype)
    if name == "A" and length == 4:
        return str(ipaddress.IPv4Address(data))
    if name == "AAAA" and length == 16:
        return str(ipaddress.IPv6Address(data))
    if name in ("NS", "CNAME", "PTR"):
        return read_name(msg, start)[0]
    if name in ("MX", "AFSDB"):
        return f"{struct.unpack('!H', data[:2])[0]} {read_name(msg, start + 2)[0]}"
    if name == "SOA":
        mname, pos = read_name(msg, start)
        rname, pos = read_name(msg, pos)
        return " ".join([mname, rname, *map(str, struct.unpack("!5I", msg[pos:pos + 20]))])
    if name in ("TXT", "HINFO"):
        return " ".join(_strings(data))
    if name == "RP":
        mbox, pos = read_name(msg, start)
        return f"{mbox} {read_name(msg, pos)[0]}"
    if name == "SRV":
        prio, weight, port = struct.unpack("!3H", data[:6])
        return f"{prio} {weight} {port} {read_name(msg, start + 6)[0]}"
    if name == "NAPTR":
        order, pref = struct.unpack("!2H", data[:4])
        pos, fields = start + 4, []
        for _ in range(3):
            n = msg[pos]
            fields.append('"' + _text(msg[pos + 1:pos + 1 + n], special='"') + '"')
            pos += 1 + n
        return f"{order} {pref} {' '.join(fields)} {read_name(msg, pos)[0]}"
    if name == "CAA":
        n = data[1]
        return f'{data[0]} {_text(data[2:2 + n])} "{_text(data[2 + n:], special=chr(34))}"'
    return f"\\# {length} {data.hex()}"


def parse(msg):
    """Parse a message into (id, flags, rcode, answer records)."""
    try:
        qid, flags, qdcount, ancount, _, _ = struct.unpack("!6H", msg[:12])
        pos = 12
        for _ in range(qdcount):
            pos = read_name(msg, pos)[1] + 4
        records = []
        for _ in range(ancount):
            owner, pos = read_name(msg, pos)
            rtype, _, ttl, length = struct.unpack("!HHIH", msg[pos:pos + 10])
            pos += 10
            if pos + length > len(msg):
                raise DNSError("truncated record")
            records.append({
                "name": owner,
                "ttl": ttl,
                "type": TYPE_NAMES.get(rtype, f"TYPE{rtype}"),
                "value": decode_rdata(rtype, msg, pos, length),
            })
            pos += length
    except (IndexError, struct.error, ValueError) as exc:
        raise DNSError("malformed DNS message") from exc
    return qid, flags, flags & 0x000F, records


def build_query(name, rtype, recurse=True):
    qid = secrets.randbits(16)
    header = struct.pack("!6H", qid, 0x0100 if recurse else 0, 1, 0, 0, 0)
    return qid, header + encode_name(name) + struct.pack("!2H", TYPES[rtype], 1)


def system_resolver():
    try:
        with open("/etc/resolv.conf") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) > 1 and parts[0] == "nameserver":
                    return parts[1]
    except OSError:
        pass
    return "1.1.1.1"


def _recv_exact(sock, n, deadline):
    buf = b""
    while len(buf) < n:
        left = deadline - time.monotonic()
        if left <= 0:
            raise DNSError("timed out")
        sock.settimeout(left)
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise DNSError("server closed the connection")
        buf += chunk
    return buf


def _recv_message(sock, deadline):
    length = struct.unpack("!H", _recv_exact(sock, 2, deadline))[0]
    return _recv_exact(sock, length, deadline)


def _send_tcp(sock, packet):
    sock.sendall(struct.pack("!H", len(packet)) + packet)


def query(name, rtype, server=None, port=53, timeout=4.0):
    """Return the answer records for name/rtype ([] if there are none)."""
    server = server or system_resolver()
    qid, packet = build_query(name, rtype)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((server, port))
            sock.send(packet)
            reply = sock.recv(4096)
        rid, flags, rcode, records = parse(reply) if not reply[2] & 0x02 else (qid, 0x0200, 0, [])
        if flags & 0x0200:  # truncated: ask again over TCP
            with socket.create_connection((server, port), timeout) as sock:
                _send_tcp(sock, packet)
                rid, flags, rcode, records = parse(_recv_message(sock, time.monotonic() + timeout))
    except (OSError, IndexError) as exc:
        raise DNSError(f"{rtype} query for {name} failed: {exc}") from exc
    if rid != qid:
        raise DNSError("reply ID does not match the query")
    if rcode == 3:
        return []
    if rcode:
        raise DNSError(f"{name}: server answered {RCODES.get(rcode, rcode)}")
    return records


def axfr(zone, server, port=53, timeout=30.0):
    """Request a full zone transfer from one server address."""
    qid, packet = build_query(zone, "AXFR", recurse=False)
    deadline = time.monotonic() + timeout
    records, soas = [], 0
    try:
        with socket.create_connection((server, port), min(timeout, 8.0)) as sock:
            _send_tcp(sock, packet)
            while soas < 2:
                rid, _, rcode, answers = parse(_recv_message(sock, deadline))
                if rid != qid:
                    raise DNSError("reply ID does not match the query")
                if rcode:
                    raise DNSError(f"transfer refused: {RCODES.get(rcode, rcode)}")
                if not answers:
                    raise DNSError("transfer refused: empty answer")
                if not records and answers[0]["type"] != "SOA":
                    raise DNSError("not a zone transfer: first record is not SOA")
                soas += sum(r["type"] == "SOA" for r in answers)
                records += answers
                if len(records) > MAX_RECORDS:
                    raise DNSError(f"zone larger than {MAX_RECORDS} records, giving up")
    except OSError as exc:
        raise DNSError(f"connection failed: {exc}") from exc
    if records[-1]["type"] == "SOA":
        records.pop()  # the closing SOA repeats the opening one
    return records
