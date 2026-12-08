"""End-to-end UDP tests: real server, real sockets, real handshake.

Run with:  python -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import queue
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from client.client import ChatClient  # noqa: E402
from common import protocol as scp  # noqa: E402
from server.server import ChatServer, UserStore  # noqa: E402

PASSWORD = "correct-horse-battery"


def make_database(directory: Path, usernames=("alice", "bob")) -> Path:
    path = directory / "users.json"
    users = {}
    for name in usernames:
        salt = scp.new_salt()
        users[name] = {
            "salt": salt.hex(),
            "verifier": scp.password_verifier(PASSWORD, salt).hex(),
            "created": "2026-01-01T00:00:00Z",
        }
    path.write_text(json.dumps({"users": users}), encoding="utf-8")
    return path


class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        path = make_database(Path(cls.temp.name))
        cls.server = ChatServer("127.0.0.1", 0, UserStore(path))
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        deadline = time.time() + 5
        while cls.server.socket is None and time.time() < deadline:
            time.sleep(0.01)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.thread.join(timeout=5)
        cls.temp.cleanup()

    def setUp(self) -> None:
        self.clients: list[ChatClient] = []
        deadline = time.time() + 5
        while self.server.online_count() and time.time() < deadline:
            time.sleep(0.02)

    def tearDown(self) -> None:
        for client in self.clients:
            client.close()
        deadline = time.time() + 5
        while self.server.online_count() and time.time() < deadline:
            time.sleep(0.02)

    def connect(self, username: str, password: str = PASSWORD) -> ChatClient:
        client = ChatClient("127.0.0.1", self.server.port, username)
        client.connect()
        client.handshake(password)
        client.start()
        self.clients.append(client)
        return client

    def wait_for(self, client: ChatClient, predicate, timeout: float = 5.0):
        deadline = time.time() + timeout
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise AssertionError("expected message did not arrive")
            try:
                message = client.inbox.get(timeout=remaining)
            except queue.Empty:
                raise AssertionError("expected message did not arrive") from None
            if predicate(message):
                return message

    def test_successful_handshake_and_welcome(self) -> None:
        alice = self.connect("alice")
        welcome = self.wait_for(
            alice, lambda m: m["type"] == "system" and "connected" in m["text"]
        )
        self.assertIn("alice", welcome["text"])

    def test_wrong_password_is_rejected(self) -> None:
        client = ChatClient("127.0.0.1", self.server.port, "alice")
        client.connect()
        with self.assertRaises(scp.AuthError):
            client.handshake("not-the-password")
        client.close()

    def test_message_is_broadcast_to_every_client(self) -> None:
        alice = self.connect("alice")
        bob = self.connect("bob")
        alice.send_message({"type": "chat", "text": "hello from alice"})
        for client in (alice, bob):
            message = self.wait_for(client, lambda m: m["type"] == "chat")
            self.assertEqual(message["from"], "alice")
            self.assertEqual(message["text"], "hello from alice")

    def test_users_command(self) -> None:
        alice = self.connect("alice")
        bob = self.connect("bob")
        alice.send_message({"type": "command", "name": "users"})
        message = self.wait_for(alice, lambda m: m["type"] == "users")
        self.assertEqual(message["users"], ["alice", "bob"])

    def test_duplicate_login_is_rejected(self) -> None:
        first = self.connect("alice")
        self.wait_for(first, lambda m: m["type"] == "system")
        second = ChatClient("127.0.0.1", self.server.port, "alice")
        second.connect()
        with self.assertRaises(scp.AuthError):
            second.handshake(PASSWORD)
        second.close()


if __name__ == "__main__":
    unittest.main()
