"""SCP/UDP 2.0: packet framing, AES-256-CTR encryption and key agreement.

This module is shared by the SecuChat client and server and uses only the
Python standard library, so both programs run on a stock Windows or Linux
installation with no third-party packages.

Wire format of every datagram (integers are big-endian):

    +---------------------------------------------------------------+
    | ver | type | flags | rsv | session id | seq | ack | payload len |
    +---------------------------------------------------------------+
    | payload (0..1146 bytes)                                       |
    +---------------------------------------------------------------+
    | HMAC-SHA256 tag (32 bytes; all zero on handshake datagrams)   |
    +---------------------------------------------------------------+

The header is 22 bytes, giving 54 bytes of overhead and a 1200-byte maximum
datagram, which stays below a typical 1500-byte Ethernet MTU.

Reliability (ACKs, retransmission, duplicate suppression) lives in the client
and server; this module provides the framing, AES-256-CTR encryption and the
HMAC-SHA256 authentication used by both.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import struct
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Dict, Iterable, Optional

PROTOCOL_NAME = "SCP/UDP"
PROTOCOL_VERSION = 2
DEFAULT_PORT = 9009

HEADER = struct.Struct("!BBBBQIIH")   # 22 bytes
HEADER_SIZE = HEADER.size
TAG_LEN = 32
ZERO_TAG = b"\x00" * TAG_LEN
MAX_DATAGRAM = 1200
MAX_PAYLOAD = MAX_DATAGRAM - HEADER_SIZE - TAG_LEN   # 1146 bytes
MAX_MESSAGE_CHARS = 900
MAX_FRAME = 2048                      # defensive receive buffer

# Packet types
PKT_HELLO = 1
PKT_HELLO_REPLY = 2
PKT_CLIENT_KEY = 3
PKT_AUTH_RESULT = 4
PKT_DATA = 5
PKT_ACK = 6
PKT_PING = 7
PKT_BYE = 8
PKT_PONG = 9
HANDSHAKE_TYPES = {PKT_HELLO, PKT_HELLO_REPLY, PKT_CLIENT_KEY, PKT_AUTH_RESULT}
VALID_TYPES = set(range(1, 10))

# Reliability defaults (seconds / attempts).  Short values keep the demo
# responsive while still tolerating real packet loss.
RETRANSMIT_TIMEOUT = 0.8
MAX_RETRANSMITS = 5
HANDSHAKE_RETRY_TIMEOUT = 0.7
HANDSHAKE_ATTEMPTS = 6
IDLE_TIMEOUT = 180.0
KEEPALIVE_INTERVAL = 30.0

# RFC 3526 2048-bit MODP group (group 14).
DH_PRIME = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
DH_GENERATOR = 2
DH_EXPONENT_BYTES = 32
MIN_SHARED_BITS = 2000

PBKDF2_ITERATIONS = 200_000


class ProtocolError(Exception):
    """A peer sent a datagram that violates SCP/UDP 2.0."""


class HandshakeError(ProtocolError):
    """The handshake could not be completed."""


class AuthError(HandshakeError):
    """The peer failed to prove knowledge of the password."""


# --------------------------------------------------------------------------
# JSON and packet framing
# --------------------------------------------------------------------------
def canonical_json(obj: Dict[str, Any]) -> bytes:
    """Deterministic JSON so both sides hash identical transcripts."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def decode_json(payload: bytes) -> Dict[str, Any]:
    try:
        obj = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("payload is not valid JSON") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("payload is not a JSON object")
    return obj


@dataclass(frozen=True)
class Packet:
    version: int
    ptype: int
    flags: int
    reserved: int
    session: int
    seq: int
    ack: int
    payload: bytes


def build_packet(
    ptype: int,
    payload: bytes = b"",
    session: int = 0,
    seq: int = 0,
    ack: int = 0,
    flags: int = 0,
    mac_key: Optional[bytes] = None,
) -> bytes:
    """Serialise a datagram, appending an HMAC tag when a key is supplied."""
    if ptype not in VALID_TYPES:
        raise ValueError(f"invalid packet type {ptype}")
    if len(payload) > MAX_PAYLOAD:
        raise ProtocolError("payload exceeds the maximum datagram size")
    header = HEADER.pack(
        PROTOCOL_VERSION, ptype, flags, 0, session, seq, ack, len(payload)
    )
    if mac_key is None:
        tag = ZERO_TAG
    else:
        tag = hmac.new(mac_key, header + payload, hashlib.sha256).digest()
    return header + payload + tag


def parse_packet(data: bytes) -> Packet:
    """Validate the envelope and return a Packet (MAC is checked separately)."""
    if len(data) < HEADER_SIZE + TAG_LEN or len(data) > MAX_FRAME:
        raise ProtocolError("datagram length is out of range")
    version, ptype, flags, reserved, session, seq, ack, payload_len = HEADER.unpack_from(data)
    if version != PROTOCOL_VERSION:
        raise ProtocolError(f"unsupported protocol version {version}")
    if ptype not in VALID_TYPES:
        raise ProtocolError(f"unknown packet type {ptype}")
    if len(data) != HEADER_SIZE + payload_len + TAG_LEN:
        raise ProtocolError("payload length does not match the datagram")
    payload = data[HEADER_SIZE : HEADER_SIZE + payload_len]
    return Packet(version, ptype, flags, reserved, session, seq, ack, payload)


def verify_tag(data: bytes, mac_key: bytes) -> None:
    """Raise ProtocolError unless the trailing HMAC tag is valid."""
    if len(data) < HEADER_SIZE + TAG_LEN:
        raise ProtocolError("datagram too short")
    expected = hmac.new(
        mac_key, data[:-TAG_LEN], hashlib.sha256
    ).digest()
    if not hmac.compare_digest(data[-TAG_LEN:], expected):
        raise ProtocolError("message authentication failed (tampered datagram)")


# --------------------------------------------------------------------------
# AES-256 (FIPS 197) and CTR mode
# --------------------------------------------------------------------------
_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"
)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(value: int) -> int:
    value <<= 1
    if value & 0x100:
        value ^= 0x11B
    return value & 0xFF


def _multiply(a: int, b: int) -> int:
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


def _sub_word(word: int) -> int:
    return (
        (_SBOX[(word >> 24) & 0xFF] << 24)
        | (_SBOX[(word >> 16) & 0xFF] << 16)
        | (_SBOX[(word >> 8) & 0xFF] << 8)
        | _SBOX[word & 0xFF]
    )


@lru_cache(maxsize=64)
def _expand_key(key: bytes) -> tuple[tuple[int, ...], ...]:
    """AES-256 key schedule: 60 words -> 15 round keys of 4 words each."""
    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key")
    words = list(struct.unpack(">8I", key))
    rcon_index = 0
    for index in range(8, 60):
        temp = words[index - 1]
        if index % 8 == 0:
            temp = _sub_word(((temp << 8) & 0xFFFFFFFF) | (temp >> 24))
            temp ^= _RCON[rcon_index] << 24
            rcon_index += 1
        elif index % 8 == 4:
            temp = _sub_word(temp)
        words.append(words[index - 8] ^ temp)
    return tuple(tuple(words[4 * i : 4 * i + 4]) for i in range(15))


def _add_round_key(state: list[int], round_key: tuple[int, ...]) -> None:
    for column in range(4):
        word = round_key[column]
        base = 4 * column
        state[base] ^= (word >> 24) & 0xFF
        state[base + 1] ^= (word >> 16) & 0xFF
        state[base + 2] ^= (word >> 8) & 0xFF
        state[base + 3] ^= word & 0xFF


def _shift_rows(state: list[int]) -> None:
    for row in range(1, 4):
        values = [state[row + 4 * column] for column in range(4)]
        values = values[row:] + values[:row]
        for column in range(4):
            state[row + 4 * column] = values[column]


def _mix_columns(state: list[int]) -> None:
    for column in range(4):
        base = 4 * column
        a, b, c, d = state[base : base + 4]
        state[base] = _multiply(a, 2) ^ _multiply(b, 3) ^ c ^ d
        state[base + 1] = a ^ _multiply(b, 2) ^ _multiply(c, 3) ^ d
        state[base + 2] = a ^ b ^ _multiply(c, 2) ^ _multiply(d, 3)
        state[base + 3] = _multiply(a, 3) ^ b ^ c ^ _multiply(d, 2)


def aes256_encrypt_block(key: bytes, block: bytes) -> bytes:
    """Encrypt one 16-byte block with AES-256 (FIPS 197)."""
    if len(block) != 16:
        raise ValueError("AES block must be 16 bytes")
    round_keys = _expand_key(key)
    state = list(block)
    _add_round_key(state, round_keys[0])
    for round_number in range(1, 14):
        state[:] = [_SBOX[byte] for byte in state]
        _shift_rows(state)
        _mix_columns(state)
        _add_round_key(state, round_keys[round_number])
    state[:] = [_SBOX[byte] for byte in state]
    _shift_rows(state)
    _add_round_key(state, round_keys[14])
    return bytes(state)


def aes256_ctr_xor(key: bytes, nonce: bytes, seq: int, data: bytes) -> bytes:
    """AES-256-CTR: counter block = 8-byte nonce | seq(32) | block index(32).

    Using the packet sequence number in the counter guarantees that a key and
    nonce pair is never reused, even when messages are retransmitted (the same
    datagram is resent) or when packet sizes differ.
    """
    if len(nonce) != 8:
        raise ValueError("CTR nonce must be 8 bytes")
    if seq < 0 or seq > 0xFFFFFFFF:
        raise ValueError("sequence number out of range")
    result = bytearray(len(data))
    for offset in range(0, len(data), 16):
        counter_block = nonce + struct.pack("!II", seq, offset // 16)
        keystream = aes256_encrypt_block(key, counter_block)
        chunk = data[offset : offset + 16]
        for index, byte in enumerate(chunk):
            result[offset + index] = byte ^ keystream[index]
    return bytes(result)


# --------------------------------------------------------------------------
# Diffie-Hellman, HKDF and authentication
# --------------------------------------------------------------------------
def generate_dh_keypair() -> tuple[int, int]:
    private = secrets.randbits(DH_EXPONENT_BYTES * 8) | (1 << 255)
    return private, pow(DH_GENERATOR, private, DH_PRIME)


def dh_shared_secret(private: int, peer_public: int) -> bytes:
    if not 2 <= peer_public <= DH_PRIME - 2:
        raise HandshakeError("peer DH public value is out of range")
    shared_int = pow(peer_public, private, DH_PRIME)
    if shared_int.bit_length() < MIN_SHARED_BITS:
        raise HandshakeError("peer DH public value is degenerate")
    return shared_int.to_bytes(256, "big")


def hkdf_sha256(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    block = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(block)
        counter += 1
    return bytes(okm[:length])


def derive_session_keys(
    shared_secret: bytes, client_nonce: bytes, server_nonce: bytes
) -> Dict[str, bytes]:
    """Derive per-direction AES keys, MAC keys and CTR nonce prefixes."""
    salt = b"SCP-UDP-2-KDF|" + client_nonce + server_nonce
    material = hkdf_sha256(
        salt, shared_secret, b"SCP-UDP-2 session keys", 32 * 4 + 8 * 2
    )
    return {
        "c2s_enc": material[0:32],
        "s2c_enc": material[32:64],
        "c2s_mac": material[64:96],
        "s2c_mac": material[96:128],
        "c2s_nonce": material[128:136],
        "s2c_nonce": material[136:144],
    }


def transcript_digest(payloads: Iterable[bytes]) -> bytes:
    digest = hashlib.sha256()
    for payload in payloads:
        digest.update(struct.pack("!I", len(payload)))
        digest.update(payload)
    return digest.digest()


def new_salt() -> bytes:
    return secrets.token_bytes(16)


def password_verifier(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=32
    )


def auth_proof(verifier: bytes, transcript: bytes, dh_public_hex: str) -> bytes:
    """Client proves the password without sending it; binds its DH key."""
    message = (
        b"SCP-UDP-2 client-auth|" + transcript + b"|" + dh_public_hex.encode("ascii")
    )
    return hmac.new(verifier, message, hashlib.sha256).digest()


def server_proof(server_mac_key: bytes, transcript: bytes) -> bytes:
    """Server proves it holds the same DH secret (mutual authentication)."""
    return hmac.new(
        server_mac_key, b"SCP-UDP-2 server-proof|" + transcript, hashlib.sha256
    ).digest()


def used_password_verifier(username: str) -> bytes:
    """Dummy verifier for unknown users, to prevent username enumeration."""
    salt = hashlib.sha256(b"SCP-UDP dummy user|" + username.encode()).digest()[:16]
    return password_verifier("scp-dummy-password", salt)


def short_fingerprint(public_value: int) -> str:
    digest = hashlib.sha256(str(public_value).encode("ascii")).hexdigest()
    return ":".join(digest[i : i + 4] for i in range(0, 16, 4))


# --------------------------------------------------------------------------
# Authenticated session crypto
# --------------------------------------------------------------------------
class SessionKeys:
    """Encrypt/decrypt DATA payloads for one direction of one session."""

    def __init__(
        self,
        send_key: bytes,
        recv_key: bytes,
        send_mac: bytes,
        recv_mac: bytes,
        send_nonce: bytes,
        recv_nonce: bytes,
    ) -> None:
        self.send_key = send_key
        self.recv_key = recv_key
        self.send_mac = send_mac
        self.recv_mac = recv_mac
        self.send_nonce = send_nonce
        self.recv_nonce = recv_nonce

    @classmethod
    def for_client(cls, keys: Dict[str, bytes]) -> "SessionKeys":
        return cls(keys["c2s_enc"], keys["s2c_enc"], keys["c2s_mac"],
                   keys["s2c_mac"], keys["c2s_nonce"], keys["s2c_nonce"])

    @classmethod
    def for_server(cls, keys: Dict[str, bytes]) -> "SessionKeys":
        return cls(keys["s2c_enc"], keys["c2s_enc"], keys["s2c_mac"],
                   keys["c2s_mac"], keys["s2c_nonce"], keys["c2s_nonce"])

    def seal(
        self,
        session_id: int,
        seq: int,
        message: Dict[str, Any],
        ack: int = 0,
    ) -> bytes:
        """Encrypt a JSON message into a complete DATA datagram."""
        plaintext = canonical_json(message)
        ciphertext = aes256_ctr_xor(self.send_key, self.send_nonce, seq, plaintext)
        return build_packet(
            PKT_DATA, ciphertext, session=session_id, seq=seq, ack=ack,
            mac_key=self.send_mac,
        )

    def open(self, packet: Packet, raw: bytes) -> Dict[str, Any]:
        """Verify and decrypt a received DATA packet."""
        if packet.ptype != PKT_DATA:
            raise ProtocolError("not a DATA packet")
        verify_tag(raw, self.recv_mac)
        plaintext = aes256_ctr_xor(
            self.recv_key, self.recv_nonce, packet.seq, packet.payload
        )
        return decode_json(plaintext)
