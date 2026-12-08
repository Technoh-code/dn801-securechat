"""Reliability tests: duplicate suppression and stop-and-wait retransmission."""

from __future__ import annotations

import os
import socket
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import protocol as scp  # noqa: E402
from server.server import Session  # noqa: E402


class RecordingSocket:
    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self.datagrams: list[bytes] = []

    def sendto(self, data: bytes, addr) -> int:
        self.datagrams.append(data)
        return self._sock.sendto(data, addr)

    def close(self) -> None:
        self._sock.close()


class FakeServer:
    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self.socket = RecordingSocket(self._sock)
        self.broadcasts: list[dict] = []
        self.dropped: list[str] = []

    def broadcast(self, message: dict, exclude=None) -> None:
        self.broadcasts.append(message)

    def online_count(self) -> int:
        return 1

    def online_users(self) -> list[str]:
        return ["alice"]

    def drop_session(self, session, reason: str) -> None:
        self.dropped.append(reason)

    def close(self) -> None:
        self.socket.close()


class ReliabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = FakeServer()
        self.client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.client_sock.bind(("127.0.0.1", 0))
        self.client_sock.settimeout(2.0)
        self.addCleanup(self.client_sock.close)
        self.addCleanup(self.server.close)

        self.keys = scp.derive_session_keys(
            os.urandom(256), os.urandom(32), os.urandom(32)
        )
        self.client_keys = scp.SessionKeys.for_client(self.keys)
        self.session = Session(
            self.server, self.client_sock.getsockname(), "alice", 0x1234, self.keys
        )
        self.addCleanup(self.session.close)

    def _receive_ack(self) -> scp.Packet:
        data, _ = self.client_sock.recvfrom(scp.MAX_FRAME)
        packet = scp.parse_packet(data)
        scp.verify_tag(data, self.client_keys.recv_mac)
        return packet

    def test_duplicate_and_out_of_order_packets_are_suppressed(self) -> None:
        datagram = self.client_keys.seal(
            0x1234, 1, {"type": "chat", "text": "hello"}
        )
        self.session.handle(scp.parse_packet(datagram), datagram)
        self.assertEqual(len(self.server.broadcasts), 1)
        self.assertEqual(self._receive_ack().ack, 1)

        # Retransmitted datagram: the message must not be delivered twice,
        # but the ACK must be repeated so the peer can stop retransmitting.
        self.session.handle(scp.parse_packet(datagram), datagram)
        self.assertEqual(len(self.server.broadcasts), 1)
        self.assertEqual(self._receive_ack().ack, 1)

        # Sequence 3 arrives before 2: rejected, cumulative ACK stays at 1.
        ahead = self.client_keys.seal(
            0x1234, 3, {"type": "chat", "text": "out of order"}
        )
        self.session.handle(scp.parse_packet(ahead), ahead)
        self.assertEqual(len(self.server.broadcasts), 1)
        self.assertEqual(self._receive_ack().ack, 1)

    def test_unacknowledged_message_is_retransmitted_and_drops_session(self) -> None:
        old_timeout = scp.RETRANSMIT_TIMEOUT
        old_attempts = scp.MAX_RETRANSMITS
        scp.RETRANSMIT_TIMEOUT = 0.05
        scp.MAX_RETRANSMITS = 3
        try:
            self.session.enqueue({"type": "system", "text": "needs an ack"})
            self.session.start()
            deadline = time.time() + 3.0
            while not self.server.dropped and time.time() < deadline:
                time.sleep(0.02)
        finally:
            scp.RETRANSMIT_TIMEOUT = old_timeout
            scp.MAX_RETRANSMITS = old_attempts
        self.assertEqual(len(self.server.socket.datagrams), 3)
        self.assertIn("not acknowledged", self.server.dropped[0])

    def test_ack_stops_retransmission(self) -> None:
        old_timeout = scp.RETRANSMIT_TIMEOUT
        scp.RETRANSMIT_TIMEOUT = 0.05
        try:
            self.session.enqueue({"type": "system", "text": "ack me"})
            self.session.start()
            data, _ = self.client_sock.recvfrom(scp.MAX_FRAME)
            packet = scp.parse_packet(data)
            scp.verify_tag(data, self.client_keys.recv_mac)
            ack = scp.build_packet(
                scp.PKT_ACK, session=0x1234, ack=packet.seq,
                mac_key=self.client_keys.send_mac,
            )
            # Simulate the server dispatcher delivering the ACK to the session.
            self.session.handle(scp.parse_packet(ack), ack)
            time.sleep(0.3)
        finally:
            scp.RETRANSMIT_TIMEOUT = old_timeout
        self.assertEqual(len(self.server.socket.datagrams), 1)
        self.assertEqual(self.server.dropped, [])


if __name__ == "__main__":
    unittest.main()
