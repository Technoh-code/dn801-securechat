#!/usr/bin/env python3
"""Run a scripted, real-process demonstration of SecuChat.

The harness starts the actual server and three actual client processes, drives
a conversation over their standard input, and writes every terminal to
docs/proof/demo_transcript.txt with timestamps.

Run with:  python demo/run_demo.py
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common import protocol as scp  # noqa: E402

PASSWORD = "demo-pass-2026"
USERS = ("alice", "bob", "carol")
OUTPUT = ROOT / "docs" / "proof" / "demo_transcript.txt"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def create_user_database(path: Path) -> None:
    users = {}
    for name in USERS:
        salt = scp.new_salt()
        users[name] = {
            "salt": salt.hex(),
            "verifier": scp.password_verifier(PASSWORD, salt).hex(),
            "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
    path.write_text(json.dumps({"users": users}), encoding="utf-8")


class Terminal:
    """A subprocess plus a timestamped copy of everything it prints."""

    def __init__(self, name: str, command: list[str], cwd: Path, env=None) -> None:
        self.name = name
        self.lines: list[str] = []
        self._lock = threading.Lock()
        self._ready = threading.Event()
        self.process = subprocess.Popen(
            command,
            cwd=str(cwd),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            env=env,
        )
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            stamp = time.strftime("%H:%M:%S")
            with self._lock:
                self.lines.append(f"[{stamp}] {line.rstrip()}")
                self._ready.set()

    def wait_for(self, needle: str, timeout: float = 15.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self._lock:
                if any(needle in line for line in self.lines):
                    return True
            time.sleep(0.05)
        return False

    def send(self, text: str) -> None:
        """Type a line into the process and record it like terminal echo."""
        assert self.process.stdin is not None
        stamp = time.strftime("%H:%M:%S")
        with self._lock:
            self.lines.append(f"[{stamp}] {self.name}> {text}")
        self.process.stdin.write(text + "\n")
        self.process.stdin.flush()

    def close(self) -> None:
        try:
            if self.process.stdin:
                self.process.stdin.close()
        except OSError:
            pass
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()

    def dump(self) -> str:
        with self._lock:
            return "\n".join(self.lines)


def main() -> int:
    port = free_port()
    with tempfile.TemporaryDirectory() as directory:
        db = Path(directory) / "users.json"
        create_user_database(db)
        env = dict(os.environ, SECURECHAT_PASSWORD=PASSWORD, PYTHONUNBUFFERED="1")

        print(f"Starting server on 127.0.0.1:{port} ...")
        server = Terminal(
            "server",
            [sys.executable, "-u", "server/server.py", "--port", str(port),
             "--users", str(db)],
            ROOT,
            env,
        )
        if not server.wait_for("listening", 20):
            print("server did not start:\n" + server.dump())
            return 1
        print("Server is listening. Starting clients ...")

        alice = Terminal("alice", [sys.executable, "-u", "client/client.py",
                                   "--port", str(port), "--user", "alice",
                                   "--verbose"], ROOT, env)
        bob = Terminal("bob", [sys.executable, "-u", "client/client.py",
                               "--port", str(port), "--user", "bob"], ROOT, env)
        carol = Terminal("carol", [sys.executable, "-u", "client/client.py",
                                   "--port", str(port), "--user", "carol",
                                   "--verbose"], ROOT, env)

        deadline = time.time() + 30
        while time.time() < deadline:
            if all(t.wait_for("Secure channel ready" if t.name != "bob"
                              else "Welcome", 0.1) for t in (alice, bob, carol)):
                break
            time.sleep(0.1)
        time.sleep(0.7)

        script = [
            (alice, "Hi everyone - this UDP datagram is encrypted with AES-256."),
            (bob, "Hi Alice! The handshake succeeded on my side too."),
            (carol, "Testing the group chat from carol."),
            (alice, "/users"),
            (bob, "Great - Diffie-Hellman gave us the same session keys."),
            (alice, "The server relays ciphertext; the wire never sees plaintext."),
        ]
        for terminal, text in script:
            terminal.send(text)
            time.sleep(0.9)

        for terminal in (alice, bob, carol):
            terminal.send("/quit")
        time.sleep(1.0)
        for terminal in (alice, bob, carol):
            terminal.close()
        server.process.terminate()
        try:
            server.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.process.kill()
        server.close()

        OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        report = [
            "SecuChat automated demonstration",
            "================================",
            f"Started: {time.strftime('%Y-%m-%d %H:%M:%S')}",
            f"Server: 127.0.0.1:{port}",
            f"Accounts: {', '.join(USERS)} (password: {PASSWORD})",
            "",
        ]
        for terminal in (server, alice, bob, carol):
            report += [
                f"--- {terminal.name} terminal ---",
                terminal.dump(),
                "",
            ]
        OUTPUT.write_text("\n".join(report), encoding="utf-8")
        print(f"Demonstration complete. Transcript: {OUTPUT}")

        # Fail loudly if the conversation did not actually happen.
        checks = {
            "server relayed a message": "relayed" in server.dump(),
            "alice received bob": "bob: Hi Alice!" in alice.dump(),
            "bob received alice": "alice: Hi everyone" in bob.dump(),
            "carol received alice": "alice: Hi everyone" in carol.dump(),
            "user list delivered": "online (3)" in alice.dump(),
        }
        for label, ok in checks.items():
            print(("PASS " if ok else "FAIL ") + label)
        return 0 if all(checks.values()) else 2


if __name__ == "__main__":
    raise SystemExit(main())
