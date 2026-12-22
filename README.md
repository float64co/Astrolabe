# astrolabe

![astrolabe screenshot](screenshot.png)

Explore domains, IP addresses and autonomous systems. Python 3.10+, no dependencies.

## Install

With [pipx](https://pipx.pypa.io), from the project folder:

    sudo apt install pipx   # Debian and Ubuntu
    pipx ensurepath         # puts ~/.local/bin on your PATH; then open a new shell
    pipx install .

This installs a copy. After changing the code, run `pipx install --force .`, or
install with `pipx install -e .` to pick up edits directly. To remove it, run
`pipx uninstall astrolabe`.

Without pipx, link the launcher into a directory that is already on your PATH:

    sudo ln -s "$PWD/bin/astrolabe" /usr/local/bin/astrolabe

The link points at the project folder, so moving or deleting the folder breaks it.

## Use

With no arguments, `astrolabe` opens the TUI. If the first argument is not a
command but is a domain (with a dot), IP address or AS number, the TUI opens on
it, so `astrolabe example.com` is short for `astrolabe tui example.com`. Options
such as `--refresh` can go before it.

    astrolabe                      # interactive TUI; press ? for keys
    astrolabe example.com          # the TUI, starting at a domain, IP or AS number
    astrolabe look 1.1.1.1         # also: a domain, or AS13335
    astrolabe subdomains example.com
    astrolabe traceroute example.com  # live loss and latency per hop; no root needed
    astrolabe email example.com    # MX, SPF, DMARC and MTA-STS in plain English
    astrolabe dnssec example.com   # keys, signatures, verified from the root
    astrolabe overview example.com # one screen: network, routing, DNS, mail, DNSSEC
    astrolabe spf example.com      # every include, lookup count and who can send
    astrolabe compare a.com b.com  # where two network paths split
    astrolabe score AS13335        # how much of a network's routing RPKI covers

In the TUI, these are links under "Explore" on a domain page. Pages fill in as
sources answer, so you can read or move on while slow ones load. An IP page
also checks its route with RPKI. An AS page names each neighbour, groups them
by which side of the network they are seen on, and draws their strength (on a
square root scale). Press `o` to group them by country.

## Zone transfers (AXFR)

    astrolabe axfr zonetransfer.me   # a domain published for practising this
    astrolabe zones                  # saved transfers
    astrolabe show 1 --type TXT --grep foo
    astrolabe diff 1 2
    astrolabe nets 1                            # hosts grouped by subnet
    astrolabe search mail                       # across every saved transfer

Only request transfers from servers you have permission to test. AXFR runs only
when you ask for it; browsing never triggers it.

## Notes

- Sources: your DNS resolver, rdap.org (with WHOIS as a fallback), stat.ripe.net, ftp.ripe.net (the AS name list, about 6 MB, weekly),
  api.certspotter.com and crt.sh (often slow).
  They see what you look up.
- If your resolver strips DNSSEC signatures, the DNSSEC page asks `1.1.1.1`.
- DNSSEC signatures are checked by Astrolabe's own code (RSA, ECDSA and
  Ed25519; not Ed448). Proofs of non-existence (NSEC) are not checked.
- `score` checks at most 200 prefixes, spread across the network.
- Traceroute is Linux only. It sends UDP probes to the target.
- Data is kept in `~/.local/share/astrolabe/astrolabe.db`.
- Tests: `python3 -m unittest discover tests`
