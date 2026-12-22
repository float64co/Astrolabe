"""ncurses front end: follow links from page to page."""

import curses
import os
import re
import threading
import time

from . import atlas, dns

HELP = ("Enter open  b back  g go  x AXFR  z saved  s find  c compare  / filter  ? help  q quit")
HELP_PAGE = ("help", [(line, None) for line in (
    "# Keys",
    "  up/down, j/k     move",
    "  PgUp/PgDn        move a screen",
    "  left/right, h/l  scroll sideways",
    "  Enter            follow the selected link (marked >)",
    "  b, Backspace     back",
    "  g                go to a domain, IP or AS number",
    "  x                request a zone transfer (AXFR) for a domain",
    "  z                review saved transfers",
    "  s                search all saved transfers",
    "  c                compare the network path to two targets",
    "  o                on an AS page, group neighbours by country (again to go back)",
    "  /                filter the lines on this page (empty clears)",
    "  r                reload from the sources, ignoring the cache",
    "  q                quit",
    "# Loading",
    "  pages fill in as sources answer; you can read, follow or go back meanwhile",
)])


def split_title(title):
    """(fixed words, the thing being looked at), e.g. ("domain ", "example.com")."""
    found = re.fullmatch(r"(domain |ip |certificates for |AXFR |(?:hosts in )?transfer #\d+: |email |dnssec |"
                         r"traceroute to |routing |search: |overview of |SPF tree for |RPKI score for |"
                         r"compare |neighbours by country of |(?=AS\d+$))(.+)", title)
    return found.groups() if found else (title, "")


def thumb(total, body, top):
    """(offset, length) of the scrollbar within body rows, or None if all fits."""
    if total <= body:
        return None
    size = max(1, body * body // total)
    return round(top * (body - size) / (total - body)), size


class View:
    def __init__(self, node, page):
        self.node, (self.title, self.rows) = node, page
        self.filter, self.cursor, self.top, self.left = "", 0, 0, 0
        self.loading, self.moved = False, False
        self.stop = threading.Event()

    def visible(self):
        needle = self.filter.lower()
        return [r for r in self.rows if needle in r[0].lower()]

    def load(self, store):
        """Fill the page in from a background thread."""
        def show(rows):
            self.rows = list(rows)

        def work():
            try:
                show(atlas.page(store, self.node, show, self.stop)[1])
            except atlas.Cancelled:
                pass
            except Exception as exc:  # a thread must never write over the screen
                show(self.rows + [(atlas.clean(f"failed: {exc}"), None)])
            finally:
                self.loading = False

        self.loading = True
        threading.Thread(target=work, daemon=True).start()


class App:
    def __init__(self, screen, store, start):
        self.screen, self.store, self.status = screen, store, ""
        self.dropped = []  # views removed from history, to be stopped
        self.history = [View(("zones", None), atlas.page(store, ("zones", None)))]
        self.accent = self.target = curses.A_BOLD
        self.scroll = curses.A_NORMAL
        self.brand, self.bar = curses.A_BOLD, curses.A_REVERSE  # without colour
        self.box, self.field, self.button = curses.A_REVERSE, curses.A_NORMAL, curses.A_BOLD
        if curses.has_colors():
            curses.use_default_colors()
            # colour 32 is the closest of the 256 to #088ce0
            full = curses.COLORS >= 256
            curses.init_pair(1, 32 if full else curses.COLOR_CYAN, -1)
            self.accent |= curses.color_pair(1)
            self.scroll = curses.color_pair(1)
            curses.init_pair(6, 208 if full else curses.COLOR_YELLOW, -1)  # orange
            self.target |= curses.color_pair(6)
            # 231 and 16 are true white and black, which themes do not remap
            white = 231 if full else curses.COLOR_WHITE
            curses.init_pair(2, white, 16 if full else curses.COLOR_BLACK)
            curses.init_pair(3, 32 if full else curses.COLOR_BLUE, white)
            self.brand = curses.A_BOLD | curses.color_pair(2)
            self.bar = curses.A_BOLD | curses.color_pair(3)
            curses.init_pair(4, 16 if full else curses.COLOR_BLACK,
                             252 if full else curses.COLOR_WHITE)
            curses.init_pair(5, white, 32 if full else curses.COLOR_BLUE)
            self.box, self.button = curses.color_pair(4), curses.color_pair(5)
            self.field = curses.color_pair(2)  # white on black
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        if start:
            self.open(start)

    @property
    def view(self):
        return self.history[-1]

    def put(self, y, x, text, attr=0):
        height, width = self.screen.getmaxyx()
        if 0 <= y < height and x < width:
            try:
                self.screen.addnstr(y, x, text, width - x, attr)
            except curses.error:  # writing the bottom-right cell raises
                pass

    def stop_hidden(self):
        """Traceroute and score pages stop probing once you move away from them."""
        for view in {*self.history[:-1], *self.dropped}:
            if view.node and view.node[0] in ("traceroute", "score"):
                view.stop.set()
        self.dropped.clear()

    def compare(self):
        kind, value = self.view.node or (None, None)
        first = value if kind in ("domain", "ip", "traceroute", "report") else None
        if not first:
            first = self.dialog("Compare paths", "First domain or IP address")
        if not first:
            return
        second = self.dialog("Compare paths", f"Compare the path to {first} with:")
        if not second:
            return
        try:
            targets = [atlas.classify(t) for t in (first, second)]
            if "asn" in (k for k, _ in targets):
                raise ValueError("paths are traced to domains or IP addresses")
        except ValueError as exc:
            self.status = atlas.clean(exc)
            return
        self.open(("compare", " ".join(v for _, v in targets)))

    def draw(self, refresh=True):
        self.screen.erase()
        height, width = self.screen.getmaxyx()
        view, rows = self.view, self.view.visible()
        body = max(1, height - 4)
        if not view.moved:  # start on the first link, once there is one
            view.cursor = next((i for i, (_, link) in enumerate(rows) if link), 0)
        view.cursor = max(0, min(view.cursor, len(rows) - 1))
        view.top = max(min(view.top, view.cursor), view.cursor - body + 1)
        view.top = max(0, min(view.top, len(rows) - body))  # no gap after a resize
        bar = thumb(len(rows), body, view.top)
        if bar:
            width -= 1  # keep the last column for the scrollbar
        suffix = f"  [filter: {view.filter}]" if view.filter else ""
        self.put(0, 0, " Astrolabe ".rjust(20).ljust(self.screen.getmaxyx()[1]), self.bar)
        self.put(0, 0, " Float64 ", self.brand)
        fixed, target = split_title(view.title)
        self.put(1, 0, fixed, self.accent)
        self.put(1, len(fixed), target, self.target)
        self.put(1, len(fixed) + len(target), suffix, self.accent)
        for y, (text, link) in enumerate(rows[view.top:view.top + body], start=2):
            selected = view.top + y - 2 == view.cursor
            heading = text.startswith("# ")
            line = text[2:] if heading else ("> " if link else "  ") + text
            attr = self.accent if heading else 0
            if selected:
                attr |= curses.A_REVERSE
            shown = line[view.left:]
            self.put(y, 0, (shown.ljust(width) if selected else shown)[:width], attr)
        if bar:
            for y in range(bar[1]):
                self.put(2 + bar[0] + y, width, "│", self.scroll)
        status = self.status
        if not status and view.loading:
            status = f"{'|/-\\'[int(time.monotonic() * 8) % 4]} loading... (b goes back)"
        self.put(height - 2, 0, status, self.accent)
        self.put(height - 1, 0, HELP, curses.A_DIM)
        if refresh:
            self.screen.refresh()

    def open(self, node, replace=False, store=None):
        store = store or self.store
        try:
            view = View(node, (atlas.title(store, node), []))
        except (ValueError, KeyError) as exc:
            self.status = atlas.clean(exc)
            return
        view.load(store)
        if replace:
            self.dropped.append(self.view)
            self.history[-1] = view
        else:
            self.history.append(view)
        self.status = ""

    def ask(self, prompt, initial=""):
        """Read one line at the bottom of the screen. Esc returns None."""
        text = initial
        while True:
            height, width = self.screen.getmaxyx()
            self.status = (prompt + text + "_")[-(width - 1):]
            self.draw()
            try:
                key = self.screen.get_wch()
            except KeyboardInterrupt:
                key = "\x1b"
            if key in ("\n", "\r", curses.KEY_ENTER):
                self.status = ""
                return text.strip()
            if key == "\x1b":
                self.status = ""
                return None
            if key in ("\x7f", "\b", curses.KEY_BACKSPACE):
                text = text[:-1]
            elif isinstance(key, str) and key.isprintable():
                text += key

    def dialog(self, title, prompt):
        """A centred input box with OK and Cancel. Returns None if cancelled."""
        text, focus = "", 0  # focus: 0 the input row, 1 OK, 2 Cancel
        while True:
            self.draw(refresh=False)
            height, width = self.screen.getmaxyx()
            w = min(width, max(50, width * 3 // 4))
            h = min(height, 11)
            x, y = (width - w) // 2, (height - h) // 2
            inner, middle = max(0, w - 2), y + h // 2
            self.put(y, x, "┌" + f" {title} ".center(inner, "─") + "┐", self.box)
            for row in range(y + 1, y + h - 1):
                self.put(row, x, "│" + " " * inner + "│", self.box)
            self.put(y + h - 1, x, "└" + "─" * inner + "┘", self.box)
            self.put(middle - 2, x + 3, prompt[:max(0, w - 6)], self.box)
            size = max(1, w - 6)
            shown = text[max(0, len(text) - size + 1):] + ("_" if focus == 0 else "")
            self.put(middle, x + 3, shown.ljust(size), self.field)
            left = x + max(1, (w - 20) // 2)
            for number, (label, at) in enumerate((("[  OK  ]", 0), ("[ Cancel ]", 10)), start=1):
                self.put(middle + 3, left + at, label,
                         self.button if focus == number else self.box)
            self.screen.refresh()

            try:
                key = self.screen.get_wch()
            except KeyboardInterrupt:
                return None
            if key == "\x1b":
                return None
            if key in ("\n", "\r", curses.KEY_ENTER):
                return None if focus == 2 else text.strip()
            if key in ("\t", curses.KEY_DOWN):
                focus = (focus + 1) % 3
            elif key in (curses.KEY_BTAB, curses.KEY_UP):
                focus = (focus - 1) % 3
            elif focus and key in (curses.KEY_LEFT, curses.KEY_RIGHT):
                focus = 3 - focus
            elif key in ("\x7f", "\b", curses.KEY_BACKSPACE):
                text, focus = text[:-1], 0
            elif isinstance(key, str) and key.isprintable():
                text, focus = text + key, 0

    def zone_transfer(self):
        kind, value = self.view.node or (None, None)
        zone = self.ask("AXFR zone (only where you have permission): ",
                        value if kind in ("domain", "certs", "email", "dnssec") else "")
        if not zone:
            return
        try:
            kind, zone = atlas.classify(zone)
            if kind != "domain":
                raise ValueError("a zone transfer needs a domain")
        except ValueError as exc:
            self.status = atlas.clean(exc)
            return
        self.open(("axfr", zone))

    def handle(self, key):
        """Act on one key. Returns False to quit."""
        view, rows = self.view, self.view.visible()
        page = max(1, self.screen.getmaxyx()[0] - 5)
        moves = {"j": 1, "k": -1, curses.KEY_DOWN: 1, curses.KEY_UP: -1,
                 curses.KEY_NPAGE: page, curses.KEY_PPAGE: -page}
        if key == "q":
            return False
        self.status = ""
        if key in moves:
            view.cursor += moves[key]
            view.moved = True
        elif key in ("l", curses.KEY_RIGHT):
            view.left += 10
        elif key in ("h", curses.KEY_LEFT):
            view.left = max(0, view.left - 10)
        elif key in ("\n", "\r", curses.KEY_ENTER):
            if rows and rows[view.cursor][1]:
                self.open(rows[view.cursor][1])
        elif key in ("b", "\x7f", "\b", curses.KEY_BACKSPACE):
            if len(self.history) > 1:
                self.dropped.append(self.history.pop())
        elif key == "g":
            target = self.dialog("Go to", "Enter a domain, IP address or AS number")
            if target:
                try:
                    self.open(atlas.classify(target))
                except ValueError as exc:
                    self.status = atlas.clean(exc)
        elif key == "x":
            self.zone_transfer()
        elif key == "z":
            self.open(("zones", None))
        elif key == "/":
            text = self.ask("filter: ", view.filter)
            if text is not None:
                view.filter, view.cursor, view.top, view.moved = text, 0, 0, False
        elif key == "s":
            text = self.ask("search saved transfers: ")
            if text:
                self.open(("search", text))
        elif key == "o" and view.node and view.node[0] == "asn":
            self.open(("asncc", view.node[1]))
        elif key == "o" and view.node and view.node[0] == "asncc":
            if len(self.history) > 1:
                self.dropped.append(self.history.pop())
        elif key == "c":
            self.compare()
        elif key == "?":
            self.history.append(View(None, HELP_PAGE))
        elif key == "r" and view.node and view.node[0] != "axfr":  # never repeat AXFR unasked
            self.open(view.node, replace=True, store=self.store.fresh())
        return True

    def loop(self):
        while True:
            self.draw()
            try:
                # wake up regularly while loading, to show what has arrived
                self.screen.timeout(100 if self.view.loading else -1)
                try:
                    key = self.screen.get_wch()
                except curses.error:  # timed out
                    continue
                self.screen.timeout(-1)
                if not self.handle(key):
                    return
                self.stop_hidden()
            except KeyboardInterrupt:
                return


def run(store, start=None):
    os.environ.setdefault("ESCDELAY", "25")
    curses.wrapper(lambda screen: App(screen, store, start).loop())
