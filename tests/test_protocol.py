"""Unit tests for SCP/UDP 2.0 framing, AES-256 and key agreement.

Run with:  python -m unittest discover -s tests -v
"""

from __future__ import annotations

import os
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import protocol as scp  # noqa: E402


class AesTests(unittest.TestCase):
    def test_fips197_aes256_vector(self) -> None:
        key = bytes.fromhex(
            "000102030405060708090a0b0c0d0e0f"
            "101112131415161718191a1b1c1d1e1f"
        )
        plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
        ciphertext = scp.aes256_encrypt_block(key, plaintext)
        self.assertEqual(ciphertext.hex(), "8ea2b7ca516745bfeafc49904b496089")

    def test_ctr_round_trip_and_exact_length(self) -> None:
        key = os.urandom(32)
        nonce = os.urandom(8)
        plaintext = b"a message that is not a multiple of sixteen bytes"
        ciphertext = scp.aes256_ctr_xor(key, nonce, 7, plaintext)
        self.assertEqual(len(ciphertext), len(plaintext))
        self.assertEqual(scp.aes256_ctr_xor(key, nonce, 7, ciphertext), plaintext)

    def test_different_sequences_give_different_ciphertext(self) -> None:
        key = bytes(32)
        nonce = bytes(8)
        first = scp.aes256_ctr_xor(key, nonce, 1, b"same plaintext")
        second = scp.aes256_ctr_xor(key, nonce, 2, b"same plaintext")
        self.assertNotEqual(first, second)


class KdfTests(unittest.TestCase):
    def test_rfc5869_case_1(self) -> None:
        ikm = bytes.fromhex("0b" * 22)
        salt = bytes.fromhex("000102030405060708090a0b0c")
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        okm = scp.hkdf_sha256(salt, ikm, info, 42)
        self.assertEqual(
            okm.hex(),
            "3cb25f25faacd57a90434f64d0362f2a"
            "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865",
        )


class DiffieHellmanTests(unittest.TestCase):
    def test_both_sides_agree(self) -> None:
        alice_private, alice_public = scp.generate_dh_keypair()
        bob_private, bob_public = scp.generate_dh_keypair()
        self.assertEqual(
            scp.dh_shared_secret(alice_private, bob_public),
            scp.dh_shared_secret(bob_private, alice_public),
        )

    def test_rejects_degenerate_public_value(self) -> None:
        private, _ = scp.generate_dh_keypair()
        with self.assertRaises(scp.HandshakeError):
            scp.dh_shared_secret(private, 1)


class PacketTests(unittest.TestCase):
    def test_build_parse_and_mac(self) -> None:
        key = b"k" * 32
        datagram = scp.build_packet(
            scp.PKT_DATA, b"payload", session=9, seq=3, ack=2, mac_key=key
        )
        packet = scp.parse_packet(datagram)
        self.assertEqual(packet.session, 9)
        self.assertEqual(packet.seq, 3)
        self.assertEqual(packet.ack, 2)
        self.assertEqual(packet.payload, b"payload")
        scp.verify_tag(datagram, key)
        with self.assertRaises(scp.ProtocolError):
            scp.verify_tag(datagram, b"x" * 32)

    def test_tampering_is_detected(self) -> None:
        key = b"k" * 32
        datagram = bytearray(
            scp.build_packet(scp.PKT_DATA, b"payload", seq=1, mac_key=key)
        )
        datagram[scp.HEADER_SIZE] ^= 0x01
        with self.assertRaises(scp.ProtocolError):
            scp.verify_tag(bytes(datagram), key)

    def test_truncated_datagram_is_rejected(self) -> None:
        with self.assertRaises(scp.ProtocolError):
            scp.parse_packet(b"\x02\x05\x00\x00" + b"\x00" * 10)

    def test_oversized_payload_is_rejected(self) -> None:
        with self.assertRaises(scp.ProtocolError):
            scp.build_packet(scp.PKT_DATA, b"x" * (scp.MAX_PAYLOAD + 1))


class SessionCryptoTests(unittest.TestCase):
    def test_client_and_server_seal_open(self) -> None:
        keys = scp.derive_session_keys(os.urandom(256), os.urandom(32), os.urandom(32))
        client = scp.SessionKeys.for_client(keys)
        server = scp.SessionKeys.for_server(keys)

        message = {"type": "chat", "text": "hello over UDP"}
        datagram = client.seal(session_id=42, seq=1, message=message)
        packet = scp.parse_packet(datagram)
        self.assertEqual(server.open(packet, datagram), message)

        reply = {"type": "system", "text": "welcome"}
        datagram = server.seal(session_id=42, seq=1, message=reply)
        packet = scp.parse_packet(datagram)
        self.assertEqual(client.open(packet, datagram), reply)


if __name__ == "__main__":
    unittest.main()
