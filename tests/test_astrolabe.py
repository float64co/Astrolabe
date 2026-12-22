"""Offline tests. AXFR runs against a fake server on localhost."""

import socket
import struct
import threading
import unittest
from unittest import mock

from astrolabe import atlas, base, cli, dns, dnssec, mail, sources, trace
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
        rows = atlas.zone_page(store, first, rtype="a")
        self.assertEqual(rows[2][1], ("ip", "10.0.0.1"))
        self.assertIn("10.0.0.0/24", atlas.nets_page(store, first)[0][0])
        found = atlas.search_page(store, "WWW")
        self.assertIn(("ip", "10.0.0.1"), [link for _, link in found])
        self.assertIn("no matches", atlas.search_page(store, "absent")[0][0])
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


class DNSSEC(unittest.TestCase):
    # the worked example from RFC 4509
    KEY = ("256 3 5 AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZ"
           "DRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbt"
           "G9DMBmADjFDc2w/rljwvFw==")
    DS = "60485 5 2 d4b7d520e7bb5f0f67674a0cceb1e3e0614b93c4f9e99b8383f6a1e4469da50a"

    def test_key_tag_and_digest(self):
        self.assertEqual(dnssec.key_tag(dnssec.key_rdata(self.KEY)), 60485)
        self.assertTrue(dnssec.ds_matches("dskey.example.com", self.KEY, self.DS))
        self.assertFalse(dnssec.ds_matches("other.example.com", self.KEY, self.DS))


class Email(unittest.TestCase):
    def test_reads_spf_and_inherits_dmarc(self):
        zone = {("mail.example.com", "TXT"): ['"v=spf1 ip4:10.0.0.0/8 include:x.test -all"'],
                ("_dmarc.example.com", "TXT"): ['"v=DMARC1; p=none; " "sp=reject"']}

        def lookup(store, name, rtype):
            return [{"type": rtype, "value": v} for v in zone.get((name, rtype), [])]

        with mock.patch.object(base, "lookup", lookup):
            text = "\n".join(t for t, _ in mail.page(None, "mail.example.com"))
        self.assertIn("include:x.test: allow whatever x.test permits", text)
        self.assertIn("-all: reject everyone else", text)
        self.assertIn("mail that fails the checks: reject it", text)


class Loading(unittest.TestCase):
    def test_rows_arrive_one_at_a_time(self):
        sizes = []
        atlas.page(Store(":memory:"), ("zones", None), lambda rows: sizes.append(len(rows)))
        self.assertEqual(sizes, [1, 2])

    def test_a_failed_source_keeps_earlier_rows(self):
        def build():
            yield "first", None
            raise sources.SourceError("down")

        rows = base.Rows()
        base.section(rows, "x", build)
        self.assertEqual([t for t, _ in rows], ["# x", "  first", "  unavailable: down"])

    def test_traceroute_to_localhost(self):
        self.assertEqual([h[1::2] for h in trace.hops("127.0.0.1", timeout=1)], [("127.0.0.1", True)])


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
