# astrolabe

![astrolabe screenshot](screenshot.png)

Explore domains, IP addresses and autonomous systems. Python 3.10+, no dependencies.

Install the command:

    ln -s "$PWD/bin/astrolabe" ~/.local/bin/astrolabe

Use it:

    astrolabe tui example.com      # interactive; press ? for keys
    astrolabe look 1.1.1.1         # also: a domain, or AS13335
    astrolabe subdomains example.com

## Zone transfers (AXFR)

    astrolabe axfr zonetransfer.me   # a domain published for practising this
    astrolabe zones                  # saved transfers
    astrolabe show 1 --type TXT --grep foo
    astrolabe diff 1 2

Only request transfers from servers you have permission to test. AXFR runs only
when you ask for it; browsing never triggers it.

## Notes

- Sources: your DNS resolver, rdap.org (with WHOIS as a fallback), stat.ripe.net and crt.sh (often slow).
  They see what you look up.
- Data is kept in `~/.local/share/astrolabe/astrolabe.db`.
- Tests: `python3 -m unittest discover tests`
