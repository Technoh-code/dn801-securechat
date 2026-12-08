"""Render captured terminal transcripts as PNG proof-of-execution images.

The text files in docs/proof contain output captured from real Windows
terminals running the server and clients.  This script draws them inside a
terminal window frame so they can be embedded in the report.

Usage:  python tools/render_proof.py
"""

from __future__ import annotations

import re
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
PROOF = ROOT / "docs" / "proof"
DIAGRAMS = ROOT / "docs" / "diagrams"

FONT_PATH = Path("C:/Windows/Fonts/consola.ttf")
FONT_BOLD = Path("C:/Windows/Fonts/consolab.ttf")
TITLE_FONT = Path("C:/Windows/Fonts/segoeui.ttf")

BG = "#0C0C0C"
CHROME = "#202020"
TEXT = "#D4D4D4"
GREY = "#8A8A8A"
CYAN = "#56C8F0"
GREEN = "#6FCF6F"
RED = "#F06A6A"
YELLOW = "#DCDCAA"
BLUE = "#7FB3E8"

MAX_TEXT_WIDTH = 1180
LINE_HEIGHT = 21
PAD = 22
TITLE_H = 36

CHAT_RE = re.compile(r"^\[(\d{2}:\d{2}:\d{2})\]\s+([^:]+):\s(.*)$")


def load_fonts(size: int = 15):
    font = ImageFont.truetype(str(FONT_PATH), size)
    bold = ImageFont.truetype(str(FONT_BOLD), size)
    title = ImageFont.truetype(str(TITLE_FONT), 13)
    return font, bold, title


def wrap_line(line: str, font: ImageFont.FreeTypeFont, width: int) -> list[str]:
    if not line:
        return [""]
    if font.getlength(line) <= width:
        return [line]
    chunks: list[str] = []
    current = ""
    for word in line.split(" "):
        candidate = word if not current else current + " " + word
        if font.getlength(candidate) <= width:
            current = candidate
            continue
        if current:
            chunks.append(current)
        # A single word longer than the width is hard-split.
        while font.getlength(word) > width:
            cut = len(word)
            while cut > 1 and font.getlength(word[:cut]) > width:
                cut -= 1
            chunks.append(word[:cut])
            word = word[cut:]
        current = word
    if current:
        chunks.append(current)
    return chunks or [""]


def classify(line: str) -> list[tuple[str, str]]:
    if line.startswith("C:\\"):
        return [(line, TEXT)]
    if line.startswith("!"):
        return [("!", RED), (line[1:], TEXT)]
    if line.startswith("[!]"):
        return [("[!]", RED), (line[3:], TEXT)]
    if line.startswith("["):
        chat = CHAT_RE.match(line)
        if chat:
            return [
                (f"[{chat.group(1)}]", GREY),
                (f" {chat.group(2)}:", YELLOW),
                (f" {chat.group(3)}", TEXT),
            ]
        if line.startswith("[*]"):
            return [("[*]", CYAN), (line[3:], TEXT)]
        if line.startswith("[INFO]"):
            return [("[INFO]", GREEN), (line[6:], TEXT)]
    if line.startswith(">"):
        return [(">", GREEN), (line[1:], TEXT)]
    if line.strip() in {"OK", "PASS"} or line.startswith("PASS "):
        return [(line, GREEN)]
    if line.startswith("FAIL"):
        return [(line, RED)]
    return [(line, TEXT)]


def render(text_path: Path, out_path: Path, title: str) -> Path:
    font, bold, title_font = load_fonts()
    source = text_path.read_text(encoding="utf-8").rstrip("\n").splitlines()

    wrapped: list[str] = []
    for line in source:
        wrapped.extend(wrap_line(line.expandtabs(4), font, MAX_TEXT_WIDTH))

    widest = max((font.getlength(line) for line in wrapped), default=300)
    body_w = int(max(widest, 560)) + PAD * 2
    body_h = len(wrapped) * LINE_HEIGHT + PAD * 2
    width = max(body_w, 620)
    height = TITLE_H + body_h

    image = Image.new("RGB", (width, height), BG)
    draw = ImageDraw.Draw(image)

    # Title bar
    draw.rectangle([0, 0, width, TITLE_H], fill=CHROME)
    for i, colour in enumerate(("#FF5F56", "#FFBD2E", "#27C93F")):
        cx = 18 + i * 20
        draw.ellipse([cx - 6, TITLE_H // 2 - 6, cx + 6, TITLE_H // 2 + 6],
                     fill=colour)
    tw = title_font.getlength(title)
    draw.text(((width - tw) / 2, (TITLE_H - 13) / 2 - 1), title,
              font=title_font, fill="#C9C9C9")
    draw.line([(0, TITLE_H), (width, TITLE_H)], fill="#3A3A3A")

    y = TITLE_H + PAD
    for line in wrapped:
        x = PAD
        for segment, colour in classify(line):
            draw.text((x, y), segment, font=font, fill=colour)
            x += font.getlength(segment)
        y += LINE_HEIGHT

    draw.rectangle([0, 0, width - 1, height - 1], outline="#3A3A3A")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    image.save(out_path)
    print(f"  {out_path.relative_to(ROOT)}  ({width}x{height})")
    return out_path


def main() -> None:
    DIAGRAMS.mkdir(parents=True, exist_ok=True)
    jobs = [
        ("server_terminal.txt", "proof_server.png",
         "Server  -  python server/server.py --port 9009"),
        ("alice_terminal.txt", "proof_alice.png",
         "Client alice  -  python client/client.py --user alice --verbose"),
        ("bob_terminal.txt", "proof_bob.png",
         "Client bob  -  python client/client.py --user bob"),
        ("auth_failure.txt", "proof_auth_failure.png",
         "Wrong password  -  handshake rejected"),
        ("tests_summary.txt", "proof_tests.png",
         "Unit and integration tests  -  19 passed"),
        ("demo_transcript.txt", "proof_demo.png",
         "Automated three-client demonstration  -  demo/run_demo.py"),
    ]
    print("Rendering proof-of-execution images:")
    for text_name, png_name, title in jobs:
        render(PROOF / text_name, DIAGRAMS / png_name, title)


if __name__ == "__main__":
    main()
