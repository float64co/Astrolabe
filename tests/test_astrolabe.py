"""Offline tests. AXFR runs against a fake server on localhost."""

import socket
import struct
import threading
import unittest
from unittest import mock

from astrolabe import atlas, cli, dns, sources
from astrolabe.store import Store


def record(name, rtype, rdata):
    return dns.encode_name(name) + struct.pack("!HHIH", dns.TYPES[rtype], 1, 300, len(rdata)) + rdata


SOA = record("lab.test", "SOA", dns.encode_name("ns.lab.test") + dns.encode_name("me.lab.test")
             + struct.pack("!5I", 1, 2, 3, 4, 5))
HOST = record("www.lab.test", "A", bytes([10, 0, 0, 1]))
NOTE = record("lab.test", "TXT", b"\x05hi\x1b[2")


def serve(messages, rcode=0):
    """Answer one transfer with the given groups of records."""
    listener = socket.create_server(("127.0.0.1", 0))

    def handle():
        with listener, listener.accept()[0] as conn:
            request = conn.recv(512)[2:]
            for group in messages:
                reply = (request[:2] + struct.pack("!5H", 0x8400 | rcode, 0, len(group), 0, 0)
                         + b"".join(group))
                conn.sendall(struct.pack("!H", len(reply)) + reply)

    threading.Thread(target=handle, daemon=True).start()
    return listener.getsockname()[1]


class AXFR(unittest.TestCase):
    def test_transfer_across_messages(self):
        port = serve([[SOA, HOST], [NOTE, SOA]])
        records = dns.axfr("lab.test", "127.0.0.1", port, timeout=3)
        self.assertEqual([r["type"] for r in records], ["SOA", "A", "TXT"])
        self.assertEqual(records[1]["value"], "10.0.0.1")
        self.assertNotIn("\x1b", records[2]["value"])

    def test_refused(self):
        port = serve([[]], rcode=5)
        with self.assertRaisesRegex(dns.DNSError, "REFUSED"):
            dns.axfr("lab.test", "127.0.0.1", port, timeout=3)

    def test_cut_off_transfer_is_an_error(self):
        port = serve([[SOA, HOST]])
        with self.assertRaises(dns.DNSError):
            dns.axfr("lab.test", "127.0.0.1", port, timeout=3)

    def test_save_review_and_diff(self):
        store = Store(":memory:")
        first = atlas.transfer(store, "lab.test", "127.0.0.1", serve([[SOA, HOST, SOA]]))[0]
        second = atlas.transfer(store, "lab.test", "127.0.0.1", serve([[SOA, NOTE, SOA]]))[0]
        _, rows = atlas.zone_page(store, first, rtype="a")
        self.assertEqual(rows[1][1], ("ip", "10.0.0.1"))
        _, changes = atlas.diff_page(store, first, second)
        self.assertEqual([text[0] for text, _ in changes], ["-", "+"])


class Registration(unittest.TestCase):
    def test_subdomain_uses_parent(self):
        def get(url, **_):
            if url.endswith("/example.com"):
                return {"handle": "X"}
            raise sources.SourceError("HTTP 404", 404)

        with mock.patch.object(sources, "get_json", get):
            self.assertEqual(sources.registration(Store(":memory:"), "www.example.com"),
                             ("example.com", [("handle", "X")]))

    def test_whois_when_there_is_no_rdap(self):
        def ask(server, query):
            return "whois: whois.nic.test" if server == "whois.iana.org" else "Registrar: Acme"

        missing = sources.SourceError("HTTP 404", 404)
        with mock.patch.object(sources, "get_json", side_effect=missing), \
                mock.patch.object(sources, "whois", ask):
            self.assertEqual(sources.registration(Store(":memory:"), "a.test"),
                             ("a.test", [("registrar", "Acme")]))


class CommandLine(unittest.TestCase):
    def test_no_arguments_opens_the_tui(self):
        with mock.patch("astrolabe.tui.run") as run:
            self.assertEqual(cli.main(["--db", ":memory:"]), 0)
        self.assertIsNone(run.call_args.args[1])


    def test_bare_target_opens_the_tui(self):
        for word, node in (("example.com", ("domain", "example.com")),
                           ("1.1.1.1", ("ip", "1.1.1.1")), ("AS13335", ("asn", "13335"))):
            with mock.patch("astrolabe.tui.run") as run:
                self.assertEqual(cli.main(["--db", ":memory:", word]), 0)
            self.assertEqual(run.call_args.args[1], node)

    def test_commands_and_typos_are_left_alone(self):
        for argv in (["look", "example.com"], ["lok"], ["--db", "a.db", "zones"]):
            self.assertEqual(cli.with_implied_tui(argv), argv)


class Parsing(unittest.TestCase):
    def test_pointer_loop_rejected(self):
        with self.assertRaises(dns.DNSError):
            dns.parse(struct.pack("!6H", 1, 0, 1, 0, 0, 0) + b"\xc0\x0c\0\1\0\1")

    def test_classify(self):
        self.assertEqual(atlas.classify("as13335"), ("asn", "13335"))
        self.assertEqual(atlas.classify("::1"), ("ip", "::1"))
        self.assertEqual(atlas.classify("https://Example.COM/x"), ("domain", "example.com"))
        with self.assertRaises(ValueError):
            atlas.classify("no spaces")


if __name__ == "__main__":
    unittest.main()
