"""Draw the report diagrams (block diagram, flowcharts, packet format).

Everything is rendered with Pillow at 2x and downsampled, so the output is
crisp without needing graphviz.

Usage:  python tools/make_diagrams.py
"""

from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "diagrams"

S = 2
INK = "#1F2A37"
GREY = "#5C6B7A"
LIGHT = "#8494A6"
ARROW = "#44546A"
BLUE = "#2F6DB5"
BLUE_FILL = "#E9F1FB"
GREEN = "#2E7D5B"
GREEN_FILL = "#E8F5EF"
AMBER = "#8A5A00"
AMBER_FILL = "#FFF6DC"
ORANGE_FILL = "#FBEEE0"
RED = "#A33A3A"
WHITE = "#FFFFFF"

FONT_DIR = Path("C:/Windows/Fonts")
FONT_REG = FONT_DIR / "segoeui.ttf"
FONT_BOLD = FONT_DIR / "segoeuib.ttf"
FONT_MONO = FONT_DIR / "consola.ttf"


def font(size: int, bold: bool = False, mono: bool = False) -> ImageFont.FreeTypeFont:
    path = FONT_MONO if mono else (FONT_BOLD if bold else FONT_REG)
    return ImageFont.truetype(str(path), size * S)


class Canvas:
    def __init__(self, width: int, height: int, background: str = WHITE) -> None:
        self.width = width
        self.height = height
        self.image = Image.new("RGB", (width * S, height * S), background)
        self.d = ImageDraw.Draw(self.image)

    # -- primitives ------------------------------------------------------
    def box(self, x1, y1, x2, y2, fill, outline, radius=10, width=2):
        self.d.rounded_rectangle(
            [x1 * S, y1 * S, x2 * S, y2 * S], radius=radius * S,
            fill=fill, outline=outline, width=width * S,
        )

    def rect(self, x1, y1, x2, y2, fill, outline, width=2):
        self.d.rectangle(
            [x1 * S, y1 * S, x2 * S, y2 * S], fill=fill, outline=outline,
            width=width * S,
        )

    def text(self, x, y, s, size=16, bold=False, mono=False, fill=INK,
             anchor="la", align="left", spacing=1.25):
        f = font(size, bold, mono)
        if "\n" in s:
            lines = s.split("\n")
            line_h = f.size * spacing
            total = line_h * len(lines)
            if anchor.startswith("m"):
                y = y - total / (2 * S)
            for line in lines:
                if align == "center":
                    self.d.text((x * S, y * S), line, font=f, fill=fill,
                                anchor="ma")
                else:
                    self.d.text((x * S, y * S), line, font=f, fill=fill,
                                anchor="la")
                y += line_h / S
            return
        self.d.text((x * S, y * S), s, font=f, fill=fill, anchor=anchor)

    def line(self, points, fill=ARROW, width=2, dashed=False):
        pts = [(x * S, y * S) for x, y in points]
        if dashed:
            self._dashed(pts, fill, width)
            return
        self.d.line(pts, fill=fill, width=width * S, joint="curve")

    def _dashed(self, pts, fill, width, dash=8, gap=6):
        for (x1, y1), (x2, y2) in zip(pts, pts[1:]):
            length = math.hypot(x2 - x1, y2 - y1)
            if length == 0:
                continue
            ux, uy = (x2 - x1) / length, (y2 - y1) / length
            step = (dash + gap) * S
            pos = 0.0
            while pos < length:
                end = min(pos + dash * S, length)
                self.d.line([(x1 + ux * pos, y1 + uy * pos),
                             (x1 + ux * end, y1 + uy * end)],
                            fill=fill, width=width * S)
                pos += step

    def arrow(self, points, fill=ARROW, width=2, dashed=False, head=9):
        pts = [(x * S, y * S) for x, y in points]
        if dashed:
            self._dashed(pts, fill, width)
        else:
            self.d.line(pts, fill=fill, width=width * S, joint="curve")
        (x1, y1), (x2, y2) = pts[-2], pts[-1]
        angle = math.atan2(y2 - y1, x2 - x1)
        h = head * S
        left = (x2 - h * math.cos(angle - 0.42), y2 - h * math.sin(angle - 0.42))
        right = (x2 - h * math.cos(angle + 0.42), y2 - h * math.sin(angle + 0.42))
        self.d.polygon([(x2, y2), left, right], fill=fill)

    def diamond(self, cx, cy, hw, hh, text, size=15, fill=AMBER_FILL,
                outline=AMBER):
        pts = [(cx * S, (cy - hh) * S), ((cx + hw) * S, cy * S),
               (cx * S, (cy + hh) * S), ((cx - hw) * S, cy * S)]
        self.d.polygon(pts, fill=fill, outline=outline, width=2 * S)
        self.text(cx, cy, text, size=size, bold=True, fill=INK, anchor="mm",
                  align="center", spacing=1.15)

    def terminator(self, cx, cy, text, w=190, h=56, fill=BLUE_FILL,
                   outline=BLUE, size=15):
        self.box(cx - w / 2, cy - h / 2, cx + w / 2, cy + h / 2,
                 fill, outline, radius=h / 2)
        self.text(cx, cy, text, size=size, bold=True, fill=INK, anchor="mm",
                  align="center", spacing=1.15)

    def process(self, cx, cy, text, w=330, h=76, fill=BLUE_FILL, outline=BLUE,
                size=15, bold=False):
        self.box(cx - w / 2, cy - h / 2, cx + w / 2, cy + h / 2,
                 fill, outline, radius=8)
        self.text(cx, cy, text, size=size, bold=bold, fill=INK, anchor="mm",
                  align="center", spacing=1.2)

    def connector(self, cx, cy, letter="A", radius=15):
        self.d.ellipse(
            [(cx - radius) * S, (cy - radius) * S,
             (cx + radius) * S, (cy + radius) * S],
            fill=WHITE, outline=GREY, width=2 * S,
        )
        self.text(cx, cy, letter, size=15, bold=True, fill=GREY, anchor="mm")

    def label(self, x, y, text, size=13, fill=GREY, anchor="mm"):
        self.text(x, y, text, size=size, bold=True, fill=fill, anchor=anchor)

    def save(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        final = self.image.resize((self.width, self.height), Image.LANCZOS)
        final.save(path)
        print(f"  {path.relative_to(ROOT)}  ({self.width}x{self.height})")


# --------------------------------------------------------------------------
# 1. Block diagram
# --------------------------------------------------------------------------
def block_diagram() -> Canvas:
    c = Canvas(1560, 900)

    clients = [
        ("Client A  -  alice", 96),
        ("Client B  -  bob", 340),
        ("Client C  -  carol", 584),
    ]
    for title, top in clients:
        c.box(40, top, 340, top + 182, BLUE_FILL, BLUE, radius=12)
        c.box(40, top, 340, top + 36, BLUE, BLUE, radius=12)
        c.rect(40, top + 20, 340, top + 36, BLUE, BLUE, width=1)
        c.text(58, top + 18, title, size=15, bold=True, fill=WHITE, anchor="lm")
        rows = [
            "Console UI + commands",
            "SCP/UDP 2.0 framing",
            "Stop-and-wait ACK / retry",
            "AES-256-CTR + HMAC-SHA256",
        ]
        y = top + 54
        for row in rows:
            c.text(58, y, "-", size=13, bold=True, fill=BLUE, anchor="la")
            c.text(74, y, row, size=13, fill=INK, anchor="la")
            y += 27
        c.text(58, top + 158, "DH-2048 -> HKDF -> keys", size=12, fill=GREY)

    # Network
    c.box(392, 250, 700, 620, "#F5F7FA", LIGHT, radius=60)
    c.text(546, 318, "UDP / IP\nnetwork", size=21, bold=True, fill=INK,
           anchor="mm", align="center", spacing=1.25)
    c.text(546, 430, "unreliable\ndatagram\ndelivery", size=15, fill=GREY,
           anchor="mm", align="center", spacing=1.4)
    c.text(546, 534, "ciphertext only", size=13, bold=True, fill=GREEN,
           anchor="mm")
    c.text(546, 558, "1200-byte MTU-safe", size=12, fill=GREY, anchor="mm")

    for _, top in clients:
        cy = top + 90
        c.arrow([(340, cy - 4), (392, cy - 4)], fill=ARROW)
        c.arrow([(392, cy + 10), (340, cy + 10)], fill=ARROW)

    # Server container
    c.box(742, 60, 1520, 840, GREEN_FILL, GREEN, radius=14)
    c.box(742, 60, 1520, 104, GREEN, GREEN, radius=14)
    c.rect(742, 88, 1520, 104, GREEN, GREEN, width=1)
    c.text(764, 82, "Server process  -  one UDP socket, one dispatcher thread",
           size=15, bold=True, fill=WHITE, anchor="lm")

    c.box(780, 130, 1120, 214, WHITE, GREEN)
    c.text(950, 172, "UDP dispatcher\nrecvfrom, parse, validate", size=13,
           bold=True, fill=INK, anchor="mm", align="center", spacing=1.3)

    c.box(1160, 130, 1486, 214, ORANGE_FILL, AMBER)
    c.text(1323, 172, "Handshake cache\nHELLO / CLIENT_KEY", size=13,
           bold=True, fill=INK, anchor="mm", align="center", spacing=1.3)

    c.box(780, 250, 1120, 334, WHITE, GREEN)
    c.text(950, 292, "Session manager\nstate, seq, ACK, threads", size=13,
           bold=True, fill=INK, anchor="mm", align="center", spacing=1.3)

    c.box(1160, 250, 1486, 334, ORANGE_FILL, AMBER)
    c.text(1323, 292, "Per-session crypto\nAES-256-CTR + HMAC", size=13,
           bold=True, fill=INK, anchor="mm", align="center", spacing=1.3)

    c.box(780, 370, 1120, 454, WHITE, GREEN)
    c.text(950, 412, "UserStore  users.json\nsalt + PBKDF2 verifier", size=13,
           bold=True, fill=INK, anchor="mm", align="center", spacing=1.3)

    c.box(1160, 370, 1486, 454, WHITE, GREEN)
    c.text(1323, 412, "Broadcast + limits\nrate limit, idle sweep", size=13,
           bold=True, fill=INK, anchor="mm", align="center", spacing=1.3)

    c.box(780, 510, 1486, 640, "#FFFFFF", BLUE, radius=10)
    c.text(1133, 548, "Shared protocol module  -  common/protocol.py",
           size=14, bold=True, fill=BLUE, anchor="mm")
    c.text(1133, 594,
           "SCP/UDP 2.0 framing  |  DH group 14  |  HKDF-SHA256\n"
           "AES-256 (FIPS 197)  |  HMAC-SHA256  |  PBKDF2 verifier",
           size=13, fill=INK, anchor="mm", align="center", spacing=1.5)

    c.box(780, 676, 1486, 806, WHITE, GREEN, radius=10)
    c.text(1133, 708, "Security properties", size=14, bold=True,
           fill=GREEN, anchor="mm")
    c.text(1133, 762,
           "Authenticated key exchange  -  encrypt-then-MAC  -  replay and\n"
           "duplicate suppression  -  no password on the wire",
           size=13, fill=INK, anchor="mm", align="center", spacing=1.5)

    c.arrow([(700, 372), (780, 172)], fill=ARROW)
    c.arrow([(780, 190), (700, 390)], fill=ARROW)
    c.arrow([(700, 435), (780, 292)], fill=ARROW)

    c.arrow([(1120, 172), (1160, 172)], fill=ARROW)
    c.arrow([(950, 214), (950, 250)], fill=ARROW)
    c.arrow([(1323, 214), (1323, 250)], fill=ARROW)
    c.arrow([(1120, 292), (1160, 292)], fill=ARROW)
    c.arrow([(950, 334), (950, 370)], fill=ARROW)
    c.arrow([(1323, 334), (1323, 370)], fill=ARROW)

    # Legend
    c.arrow([(60, 830), (130, 830)], fill=ARROW)
    c.text(142, 830, "encrypted UDP flow", size=12, fill=GREY, anchor="lm")
    c.box(60, 852, 92, 872, WHITE, GREEN, radius=4)
    c.text(102, 862, "server component", size=12, fill=GREY, anchor="lm")
    c.box(250, 852, 282, 872, ORANGE_FILL, AMBER, radius=4)
    c.text(292, 862, "cryptographic component", size=12, fill=GREY, anchor="lm")
    return c


# --------------------------------------------------------------------------
# 2. Client flowchart
# --------------------------------------------------------------------------
def client_flowchart() -> Canvas:
    c = Canvas(1200, 1600)
    cx = 400
    right = 930
    hw = 165

    def down(x, y1, y2, fill=ARROW):
        c.arrow([(x, y1), (x, y2)], fill=fill)

    # Start
    c.terminator(cx, 50, "Start", w=150)
    down(cx, 78, 105)

    c.process(cx, 145, "Parse arguments\nhost, port, username, --verbose", h=76)
    down(cx, 183, 216)

    c.process(cx, 255, "Create UDP socket\nconnect() to server address", h=60)
    down(cx, 285, 321)

    c.process(cx, 365, "Send HELLO\nusername + 32-byte client nonce", h=70)
    hello_top, hello_bottom = 330, 400
    down(cx, 400, 431)

    # Decision: SERVER_HELLO received
    d1 = 495
    c.diamond(cx, d1, 155, 64, "SERVER_HELLO\nreceived?")
    c.arrow([(cx + 155, d1), (right - 150, d1)])
    c.label(cx + 205, d1 - 16, "No", fill=RED)
    c.process(right, d1, "Retransmit HELLO\n(attempt < 6)", w=300, h=64,
              fill=AMBER_FILL, outline=AMBER, size=13)
    c.text(right, d1 + 46, "after 6 attempts: report timeout and exit(3)",
           size=11, fill=RED, anchor="mm")
    # retry loop back into Send HELLO
    c.arrow([(right + 150, d1), (1140, d1), (1140, 365), (cx + hw, 365)],
            fill=ARROW)
    c.text(1148, 430, "retry", size=11, fill=GREY, anchor="lm")
    c.label(cx + 10, 573, "Yes", fill=GREEN, anchor="lm", size=11)

    # verify keys
    down(cx, d1 + 64, 587)
    c.process(cx, 625, "Verify version and group\nGenerate DH-2048 keypair, derive keys", h=76)
    down(cx, 663, 700)

    c.process(cx, 735, "Send CLIENT_KEY\nDH public value + HMAC password proof", h=70)
    down(cx, 770, 800)

    # Decision: auth ok
    d2 = 860
    c.diamond(cx, d2, 155, 60, "AUTH_RESULT\nok?")
    c.arrow([(cx + 155, d2), (right - 150, d2)])
    c.label(cx + 205, d2 - 16, "No", fill=RED)
    c.terminator(right, d2, "Print auth error\nExit(2)", w=280, h=62,
                 fill="#FBE9E9", outline=RED, size=13)
    c.label(cx + 10, 932, "Yes", fill=GREEN, anchor="lm", size=11)
    down(cx, d2 + 60, 943)

    # Decision: server proof
    d3 = 1005
    c.diamond(cx, d3, 155, 60, "Server proof\nvalid?")
    c.arrow([(cx + 155, d3), (right - 150, d3)])
    c.label(cx + 205, d3 - 16, "No", fill=RED)
    c.terminator(right, d3, "Abort: bad proof\nExit(3)", w=280, h=62,
                 fill="#FBE9E9", outline=RED, size=13)
    c.label(cx + 10, 1073, "Yes", fill=GREEN, anchor="lm", size=11)
    down(cx, d3 + 60, 1080)

    c.process(cx, 1112, "Start receive, send and keepalive threads", h=60)
    down(cx, 1142, 1167)

    c.process(cx, 1197, "Read console line", h=56)
    down(cx, 1225, 1253)

    # Decision: input type
    d4 = 1315
    c.diamond(cx, d4, 150, 62, "Input type?")

    # /quit
    c.arrow([(cx + 150, d4), (right - 140, d4)])
    c.label(cx + 196, d4 - 16, "/quit", fill=RED)
    c.terminator(right, d4, "Send BYE\nClose socket", w=260, h=60,
                 fill=BLUE_FILL, outline=BLUE, size=13)

    # /users
    c.arrow([(cx - 150, d4), (212, d4)])
    c.process(130, d4, "Queue /users\ncommand", w=160, h=62, size=12)

    # text branch
    down(cx, d4 + 62, 1412)
    c.text(cx + 12, d4 + 74, "text", size=12, bold=True, fill=GREEN,
           anchor="la")
    c.process(cx, 1450, "Encrypt and send via stop-and-wait\nwait ACK, retransmit up to 5",
              h=76)

    # Return bus: both /users and chat rejoin the read step.
    c.arrow([(cx, 1488), (cx, 1540), (40, 1540), (40, 1197), (cx - hw, 1197)],
            fill=GREY, dashed=True)
    c.arrow([(130, d4 + 31), (130, 1540)], fill=GREY, dashed=True)
    c.text(52, 1207, "loop until /quit or end of input", size=11, fill=GREY,
           anchor="la")
    return c


# --------------------------------------------------------------------------
# 3. Server flowchart
# --------------------------------------------------------------------------
def server_flowchart() -> Canvas:
    c = Canvas(1200, 1340)
    cx = 400
    right = 930
    hw = 165

    def down(x, y1, y2, fill=ARROW):
        c.arrow([(x, y1), (x, y2)], fill=fill)

    def branch(y, text, size=13, h=58):
        c.arrow([(cx + hw, y), (right - 150, y)])
        c.process(right, y, text, w=300, h=h, fill="#F3F4F6", outline=LIGHT,
                  size=size)
        c.arrow([(right, y + h / 2), (right, y + h / 2 + 34)])
        c.connector(right, y + h / 2 + 50)
        c.label(right + 24, y + h / 2 + 50, "to loop", size=10, fill=LIGHT,
                anchor="lm")

    c.terminator(cx, 46, "Start", w=150)
    down(cx, 74, 102)

    c.process(cx, 142, "Load users.json\nusername -> salt + PBKDF2 verifier", h=72)
    down(cx, 178, 214)

    c.process(cx, 254, "Bind UDP socket, listen\n(single dispatcher thread)", h=64)
    down(cx, 286, 322)

    # Receive step with loop connector
    c.process(cx, 362, "recvfrom() up to 1200 bytes", h=56)
    c.connector(178, 362, "A")
    c.arrow([(193, 362), (cx - hw, 362)])
    recv_y = 362
    down(cx, 390, 428)

    # Header valid
    d1 = 492
    c.diamond(cx, d1, 155, 62, "Header valid?\nversion, type, length")
    c.label(cx + 205, d1 - 16, "No", fill=RED)
    branch(d1, "Drop datagram\nlog the reason")
    c.label(cx + 10, 566, "Yes", fill=GREEN, anchor="lm", size=11)
    down(cx, d1 + 62, 578)

    # Handshake
    d2 = 640
    c.diamond(cx, d2, 150, 62, "Handshake\npacket?")
    c.arrow([(cx + 150, d2), (right - 150, d2)])
    c.label(cx + 200, d2 - 16, "Yes", fill=GREEN)
    c.process(right, d2, "Verify HMAC proof\nreply AUTH_RESULT (ok / fail)",
              w=300, h=64, fill=ORANGE_FILL, outline=AMBER, size=13)
    c.arrow([(right, d2 + 32), (right, d2 + 66)])
    c.connector(right, d2 + 82)
    c.label(right + 24, d2 + 82, "to loop", size=10, fill=LIGHT, anchor="lm")
    c.label(cx + 10, 715, "No", fill=RED, anchor="lm", size=11)
    down(cx, d2 + 62, 728)

    # Session known
    d3 = 790
    c.diamond(cx, d3, 155, 62, "Session known?\naddress + session id")
    c.label(cx + 205, d3 - 16, "No", fill=RED)
    branch(d3, "Drop: unknown session")
    c.label(cx + 10, 865, "Yes", fill=GREEN, anchor="lm", size=11)
    down(cx, d3 + 62, 878)

    # HMAC / sequence
    d4 = 940
    c.diamond(cx, d4, 155, 62, "HMAC and sequence\nvalid?")
    c.label(cx + 205, d4 - 16, "No", fill=RED)
    branch(d4, "Discard, re-ACK\nno delivery")
    c.label(cx + 10, 1016, "Yes", fill=GREEN, anchor="lm", size=11)
    down(cx, d4 + 62, 1028)

    c.process(cx, 1066, "Process message\nchat | /users | BYE | PING", h=72)
    down(cx, 1102, 1136)

    c.process(cx, 1174, "Send cumulative ACK\nthen broadcast to all sessions", h=72)
    down(cx, 1210, 1248)
    c.connector(cx, 1264, "A")
    c.text(cx + 26, 1264, "next datagram", size=11, fill=GREY, anchor="lm")

    # Shutdown note
    c.text(cx, 1312, "On SIGINT: close all sessions and the socket", size=12,
           fill=GREY, anchor="mm")
    return c


# --------------------------------------------------------------------------
# 4. Packet format
# --------------------------------------------------------------------------
def packet_format() -> Canvas:
    c = Canvas(1400, 470)
    top = 150
    height = 92

    fields = [
        ("ver", "1", 64),
        ("type", "1", 74),
        ("flags", "1", 74),
        ("rsv", "1", 64),
        ("session id", "8", 190),
        ("seq", "4", 110),
        ("ack", "4", 110),
        ("len", "2", 84),
    ]
    payload_w = 340
    tag_w = 190

    x = 40
    for name, size, width in fields:
        c.box(x, top, x + width, top + height, BLUE_FILL, BLUE, radius=3)
        c.text(x + width / 2, top + 26, name, size=14, bold=True, fill=INK,
               anchor="mm")
        c.text(x + width / 2, top + 56, f"{size} B", size=12, fill=GREY,
               anchor="mm")
        x += width

    header_end = x
    c.box(x, top, x + payload_w, top + height, ORANGE_FILL, AMBER, radius=3)
    c.text(x + payload_w / 2, top + 26, "encrypted payload", size=14,
           bold=True, fill=INK, anchor="mm")
    c.text(x + payload_w / 2, top + 56, "0 .. 1146 B", size=12, fill=GREY,
           anchor="mm")
    x += payload_w
    payload_end = x
    c.box(x, top, x + tag_w, top + height, GREEN_FILL, GREEN, radius=3)
    c.text(x + tag_w / 2, top + 26, "HMAC-SHA256", size=14, bold=True,
           fill=INK, anchor="mm")
    c.text(x + tag_w / 2, top + 56, "32 B", size=12, fill=GREY, anchor="mm")

    c.line([(40, top - 26), (header_end, top - 26)], fill=BLUE, width=2)
    c.line([(40, top - 32), (40, top - 20)], fill=BLUE, width=2)
    c.line([(header_end, top - 32), (header_end, top - 20)], fill=BLUE, width=2)
    c.text((40 + header_end) / 2, top - 44, "22-byte header", size=14,
           bold=True, fill=BLUE, anchor="mm")
    c.text((header_end + payload_end) / 2, top - 44,
           "up to 1146 bytes", size=13, fill=AMBER, anchor="mm")
    c.text(payload_end + tag_w / 2, top - 44, "32-byte tag", size=13,
           fill=GREEN, anchor="mm")

    offsets = [
        ("0", 40), ("1", 104), ("2", 178), ("3", 252), ("4", 316),
        ("11", 506), ("12", 616), ("16", 726), ("20", 810),
    ]
    for label, ox in offsets:
        c.text(ox, top + height + 22, label, size=11, fill=GREY, anchor="mm")
    c.text(header_end + payload_w / 2, top + height + 22, "22", size=11,
           fill=GREY, anchor="mm")
    c.text(payload_end, top + height + 22, "1168", size=11, fill=GREY,
           anchor="mm")
    c.text(payload_end + tag_w, top + height + 22, "1199", size=11, fill=GREY,
           anchor="mm")
    c.text(40, top + height + 52, "byte offset", size=11, fill=GREY,
           anchor="lm")

    notes = [
        "Integers are big-endian.  Handshake datagrams carry an all-zero tag.",
        "Encrypt-then-MAC: the tag covers the 22-byte header and the ciphertext.",
        "22 + 1146 + 32 = 1200 bytes, below the 1500-byte Ethernet MTU, so no IP fragmentation.",
        "AES-256-CTR counter block = session nonce (8 B) || sequence (4 B) || block index (4 B).",
    ]
    ny = top + height + 96
    for note in notes:
        c.text(40, ny, "-", size=12, bold=True, fill=BLUE, anchor="la")
        c.text(58, ny, note, size=12, fill=INK, anchor="la")
        ny += 30
    return c


# --------------------------------------------------------------------------
# 5. Handshake sequence
# --------------------------------------------------------------------------
def handshake_sequence() -> Canvas:
    c = Canvas(1320, 800)
    lanes = [("Client", 190), ("Server", 660), ("UserStore", 1090)]
    top = 56
    bottom = 726
    for name, x in lanes:
        c.box(x - 95, top, x + 95, top + 54, BLUE_FILL, BLUE, radius=8)
        c.text(x, top + 27, name, size=16, bold=True, fill=INK, anchor="mm")
        c.line([(x, top + 54), (x, bottom)], fill=LIGHT, width=2, dashed=True)

    def message(y, a, b, text, note=None, colour=ARROW):
        x1 = lanes[a][1]
        x2 = lanes[b][1]
        c.arrow([(x1, y), (x2, y)], fill=colour)
        c.text((x1 + x2) / 2, y - 15, text, size=12, bold=True, fill=INK,
               anchor="mm")
        if note:
            c.text((x1 + x2) / 2, y + 17, note, size=10, fill=GREY, anchor="mm")

    def note(y, x1, x2, text):
        c.box(x1, y - 22, x2, y + 24, "#F7F9FC", LIGHT, radius=6)
        c.text((x1 + x2) / 2, y + 1, text, size=10, fill=INK, anchor="mm")

    y = 156
    message(y, 0, 1, "HELLO", "user name, 32-byte client nonce")
    y += 66
    message(y, 1, 2, "lookup(user)", "salt + PBKDF2 verifier", colour=GREY)
    y += 66
    message(y, 1, 0, "SERVER_HELLO", "server nonce, salt, DH public value")
    y += 70
    note(y, 300, 1180,
         "Client: ephemeral DH keypair, shared secret, HKDF-SHA256 -> 4 keys + 2 nonces, HMAC proof")
    y += 74
    message(y, 0, 1, "CLIENT_KEY", "client DH public value + auth proof")
    y += 66
    note(y, 430, 1180,
         "Server: derive the same keys and verify the proof in constant time")
    y += 74
    message(y, 1, 0, "AUTH_RESULT", "ok + server proof over the transcript")
    y += 66
    note(y, 60, 900,
         "Client: verify the server proof - the channel is mutually authenticated")
    y += 76
    message(y, 0, 1, "DATA (encrypted)   <->   ACK",
            "sequence numbers, retransmission on loss", colour=GREEN)
    return c


def main() -> None:
    print("Drawing diagrams:")
    block_diagram().save(OUT / "block_diagram.png")
    client_flowchart().save(OUT / "client_flowchart.png")
    server_flowchart().save(OUT / "server_flowchart.png")
    packet_format().save(OUT / "packet_format.png")
    handshake_sequence().save(OUT / "handshake_sequence.png")


if __name__ == "__main__":
    main()
