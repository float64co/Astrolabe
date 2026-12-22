"""A small DNS client: ordinary queries and AXFR, standard library only."""

import base64
import ipaddress
import secrets
import socket
import struct
import time

TYPES = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "HINFO": 13, "MX": 15,
    "TXT": 16, "RP": 17, "AFSDB": 18, "AAAA": 28, "SRV": 33, "NAPTR": 35,
    "DS": 43, "RRSIG": 46, "NSEC": 47, "DNSKEY": 48, "NSEC3": 50, "NSEC3PARAM": 51,
    "CDS": 59, "CDNSKEY": 60, "AXFR": 252, "CAA": 257,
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


def _type_bitmap(data):
    pos, found = 0, []
    while pos < len(data):
        window, size = data[pos], data[pos + 1]
        for i, byte in enumerate(data[pos + 2:pos + 2 + size]):
            for bit in range(8):
                if byte & (0x80 >> bit):
                    number = window * 256 + i * 8 + bit
                    found.append(TYPE_NAMES.get(number, f"TYPE{number}"))
        pos += 2 + size
    return " ".join(found)


def _stamp(seconds):
    return time.strftime("%Y%m%d%H%M%S", time.gmtime(seconds))


def _wire_name(msg, pos):
    """(uncompressed lower-case name, position after it), for signature checks."""
    out, end, lowest = b"", None, pos
    while True:
        length = msg[pos]
        if length & 0xC0 == 0xC0:
            target = ((length & 0x3F) << 8) | msg[pos + 1]
            if end is None:
                end = pos + 2
            if target >= lowest:
                raise DNSError("bad compression pointer")
            pos = lowest = target
        elif length == 0:
            return out + b"\0", (pos + 1 if end is None else end)
        else:
            out += bytes([length]) + msg[pos + 1:pos + 1 + length].lower()
            pos += 1 + length


def canonical_rdata(rtype, msg, start, length):
    """Record data as DNSSEC signs it (RFC 4034, section 6.2)."""
    name = TYPE_NAMES.get(rtype)
    if name in ("NS", "CNAME", "PTR"):
        return _wire_name(msg, start)[0]
    if name == "MX":
        return msg[start:start + 2] + _wire_name(msg, start + 2)[0]
    if name == "SRV":
        return msg[start:start + 6] + _wire_name(msg, start + 6)[0]
    if name == "SOA":
        mname, pos = _wire_name(msg, start)
        rname, pos = _wire_name(msg, pos)
        return mname + rname + msg[pos:pos + 20]
    return msg[start:start + length]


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
    if name in ("DS", "CDS"):
        tag, alg, digest_type = struct.unpack("!HBB", data[:4])
        return f"{tag} {alg} {digest_type} {data[4:].hex()}"
    if name in ("DNSKEY", "CDNSKEY"):
        flags, protocol, alg = struct.unpack("!HBB", data[:4])
        return f"{flags} {protocol} {alg} {base64.b64encode(data[4:]).decode()}"
    if name == "RRSIG":
        covered, alg, labels, ttl, expires, began, tag = struct.unpack("!HBBIIIH", data[:18])
        signer, pos = read_name(msg, start + 18)
        return (f"{TYPE_NAMES.get(covered, f'TYPE{covered}')} {alg} {labels} {ttl} {_stamp(expires)} "
                f"{_stamp(began)} {tag} {signer} {base64.b64encode(msg[pos:start + length]).decode()}")
    if name == "NSEC":
        following, pos = read_name(msg, start)
        return f"{following} {_type_bitmap(msg[pos:start + length])}"
    if name in ("NSEC3", "NSEC3PARAM"):
        alg, flags, iterations, n = struct.unpack("!BBHB", data[:5])
        head = f"{alg} {flags} {iterations} {data[5:5 + n].hex() or '-'}"
        if name == "NSEC3PARAM":
            return head
        size = data[5 + n]
        following = base64.b32hexencode(data[6 + n:6 + n + size]).decode().rstrip("=")
        return f"{head} {following} {_type_bitmap(data[6 + n + size:])}"
    return f"\\# {length} {data.hex()}"


def parse(msg, wire=False):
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
            if wire:
                records[-1]["wire"] = canonical_rdata(rtype, msg, pos, length).hex()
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


def _exchange(name, rtype, server, port, timeout, dnssec=False, unchecked=False):
    """Send one query. Return (flags, rcode, answer records)."""
    qid, packet = build_query(name, rtype)
    if dnssec:  # add an EDNS record with the DO bit, asking for signatures
        packet = (packet[:10] + struct.pack("!H", 1) + packet[12:]
                  + b"\0" + struct.pack("!HHIH", 41, 1232, 0x8000, 0))
    if unchecked:  # CD bit: hand over the data even if validation fails
        packet = packet[:3] + bytes([packet[3] | 0x10]) + packet[4:]
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((server, port))
            sock.send(packet)
            try:
                reply = sock.recv(4096)
            except TimeoutError:  # UDP gets lost: ask once more
                sock.send(packet)
                reply = sock.recv(4096)
        rid, flags, rcode, records = parse(reply, dnssec) if not reply[2] & 0x02 else (qid, 0x0200, 0, [])
        if flags & 0x0200:  # truncated: ask again over TCP
            with socket.create_connection((server, port), timeout) as sock:
                _send_tcp(sock, packet)
                rid, flags, rcode, records = parse(
                    _recv_message(sock, time.monotonic() + timeout), dnssec)
    except (OSError, IndexError) as exc:
        raise DNSError(f"{rtype} query for {name} failed: {exc}") from exc
    if rid != qid:
        raise DNSError("reply ID does not match the query")
    if rcode and rcode != 3:
        raise DNSError(f"{name}: server answered {RCODES.get(rcode, rcode)}")
    return flags, rcode, records


def query(name, rtype, server=None, port=53, timeout=4.0):
    """Return the answer records for name/rtype ([] if there are none)."""
    return _exchange(name, rtype, server or system_resolver(), port, timeout)[2]


def query_dnssec(name, rtype, server, port=53, timeout=4.0, unchecked=False):
    """Like query, with signatures. Also says whether the resolver validated it."""
    flags, _, records = _exchange(name, rtype, server, port, timeout, True, unchecked)
    return records, bool(flags & 0x0020)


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
