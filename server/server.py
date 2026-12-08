#!/usr/bin/env python3
"""SecuChat UDP server: a reliable chat service on top of SCP/UDP 2.0.

The server binds one UDP socket and routes datagrams by session id and source
address.  Each authenticated session has:

  * an AES-256-CTR + HMAC-SHA256 key set derived during the handshake,
  * a sender thread implementing stop-and-wait with retransmission and ACKs,
  * duplicate suppression and idle timeout handling.

Run with:
    python server/server.py --host 127.0.0.1 --port 9009
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import hmac
import json
import logging
import queue
import re
import secrets
import socket
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import protocol as scp  # noqa: E402

LOGGER = logging.getLogger("securedchat.server")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
MAX_CLIENTS = 50
RATE_LIMIT_MESSAGES = 10
RATE_LIMIT_WINDOW = 5.0
PENDING_TTL = 30.0
AUTH_CACHE_TTL = 20.0
FAILURE_WINDOW = 60.0
FAILURE_LIMIT = 5
BLOCK_TIME = 30.0


# --------------------------------------------------------------------------
# User database
# --------------------------------------------------------------------------
class UserStore:
    """JSON account database holding salted PBKDF2 verifiers (never passwords)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._mtime: Optional[float] = None
        self._users: Dict[str, dict] = {}
        self._reload(force=True)

    def _reload(self, force: bool = False) -> None:
        with self._lock:
            try:
                mtime = self.path.stat().st_mtime
            except FileNotFoundError:
                self._users = {}
                self._mtime = None
                return
            if not force and mtime == self._mtime:
                return
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                users = data["users"]
                if not isinstance(users, dict):
                    raise ValueError("'users' must be an object")
            except (json.JSONDecodeError, KeyError, ValueError) as exc:
                raise ValueError(f"invalid user database {self.path}: {exc}") from exc
            self._users = users
            self._mtime = mtime

    def credentials(self, username: str) -> tuple[bytes, bytes]:
        """Return (salt, verifier), or a dummy pair for unknown users."""
        self._reload()
        entry = self._users.get(username)
        if not entry:
            dummy_salt = hashlib.sha256(
                b"SCP-UDP dummy salt|" + username.encode()
            ).digest()[:16]
            return dummy_salt, scp.used_password_verifier(username)
        try:
            return bytes.fromhex(entry["salt"]), bytes.fromhex(entry["verifier"])
        except (KeyError, ValueError):
            LOGGER.error("malformed database entry for %r", username)
            return b"\x00" * 16, scp.used_password_verifier(username)


# --------------------------------------------------------------------------
# Pending handshake
# --------------------------------------------------------------------------
@dataclass
class PendingHandshake:
    username: str
    addr: tuple
    cnonce: bytes
    hello_payload: bytes
    reply_payload: bytes
    reply_datagram: bytes
    private: int
    server_public: int
    server_nonce: bytes
    session_id: int
    created: float


# --------------------------------------------------------------------------
# Authenticated session
# --------------------------------------------------------------------------
class Session:
    """One authenticated client address: reliable delivery in both directions."""

    def __init__(
        self,
        server: "ChatServer",
        addr: tuple,
        username: str,
        session_id: int,
        keys: Dict[str, bytes],
    ) -> None:
        self.server = server
        self.addr = addr
        self.username = username
        self.session_id = session_id
        self.keys = scp.SessionKeys.for_server(keys)
        self.last_activity = time.monotonic()
        self.last_recv_seq = 0
        self.next_seq = 1
        self._queue: queue.Queue = queue.Queue()
        self._stop = threading.Event()
        self._ack_event = threading.Event()
        self._ack_lock = threading.Lock()
        self._awaiting_seq = 0
        self._recent_messages: collections.deque[float] = collections.deque()
        self.thread = threading.Thread(
            target=self._send_loop, daemon=True, name=f"udp-{username}"
        )

    # -- outbound ----------------------------------------------------------
    def start(self) -> None:
        self.thread.start()

    def enqueue(self, message: dict) -> None:
        if not self._stop.is_set():
            self._queue.put(message)

    def _send_loop(self) -> None:
        """Stop-and-wait: send, wait for the ACK, retransmit on timeout."""
        while not self._stop.is_set():
            try:
                message = self._queue.get(timeout=1.0)
            except queue.Empty:
                continue
            if message is None:
                break
            seq = self.next_seq
            self.next_seq += 1
            if self.next_seq > 0xFFFFFFFF:
                self.next_seq = 1
            try:
                datagram = self.keys.seal(self.session_id, seq, message)
            except (scp.ProtocolError, ValueError) as exc:
                LOGGER.error("cannot seal message for %r: %s", self.username, exc)
                continue

            with self._ack_lock:
                self._awaiting_seq = seq
                self._ack_event.clear()
            acknowledged = False
            for _ in range(scp.MAX_RETRANSMITS):
                try:
                    self.server.socket.sendto(datagram, self.addr)
                except OSError as exc:
                    LOGGER.debug("send to %s failed: %s", self.addr, exc)
                    break
                if self._ack_event.wait(scp.RETRANSMIT_TIMEOUT):
                    acknowledged = True
                    break
                if self._stop.is_set():
                    break
            if not acknowledged and not self._stop.is_set():
                self.server.drop_session(self, "message was not acknowledged")
                break

    def send_control(self, ptype: int, ack: int = 0) -> None:
        try:
            datagram = scp.build_packet(
                ptype, session=self.session_id, ack=ack,
                mac_key=self.keys.send_mac,
            )
            self.server.socket.sendto(datagram, self.addr)
        except OSError:
            pass

    # -- inbound -----------------------------------------------------------
    def handle(self, packet: scp.Packet, raw: bytes) -> None:
        self.last_activity = time.monotonic()
        if packet.ptype == scp.PKT_ACK:
            scp.verify_tag(raw, self.keys.recv_mac)
            with self._ack_lock:
                if packet.ack == self._awaiting_seq:
                    self._ack_event.set()
            return
        if packet.ptype == scp.PKT_PING:
            scp.verify_tag(raw, self.keys.recv_mac)
            self.send_control(scp.PKT_PONG)
            return
        if packet.ptype == scp.PKT_PONG:
            scp.verify_tag(raw, self.keys.recv_mac)
            return
        if packet.ptype == scp.PKT_BYE:
            scp.verify_tag(raw, self.keys.recv_mac)
            self.server.drop_session(self, "left normally")
            return
        if packet.ptype != scp.PKT_DATA:
            return

        try:
            message = self.keys.open(packet, raw)
        except scp.ProtocolError as exc:
            LOGGER.warning("rejected datagram from %r: %s", self.username, exc)
            return

        # Cumulative ACK + duplicate/out-of-order suppression.
        if packet.seq <= self.last_recv_seq:
            self.send_control(scp.PKT_ACK, self.last_recv_seq)
            LOGGER.debug("duplicate seq=%d from %r (re-ACKed)",
                         packet.seq, self.username)
            return
        if packet.seq != self.last_recv_seq + 1:
            self.send_control(scp.PKT_ACK, self.last_recv_seq)
            LOGGER.warning("out-of-order seq=%d from %r (expected %d)",
                           packet.seq, self.username, self.last_recv_seq + 1)
            return
        self.last_recv_seq = packet.seq
        self.send_control(scp.PKT_ACK, packet.seq)
        self._process(message)

    def _process(self, message: dict) -> None:
        kind = message.get("type")
        if kind == "chat":
            now = time.monotonic()
            while (self._recent_messages
                   and now - self._recent_messages[0] > RATE_LIMIT_WINDOW):
                self._recent_messages.popleft()
            if len(self._recent_messages) >= RATE_LIMIT_MESSAGES:
                self.enqueue({"type": "error", "text": "rate limit reached; slow down",
                              "ts": time.time()})
                return
            self._recent_messages.append(now)
            text = message.get("text")
            if not isinstance(text, str):
                return
            text = text.strip()
            if not text or len(text) > scp.MAX_MESSAGE_CHARS:
                self.enqueue({"type": "error",
                              "text": f"message must be 1-{scp.MAX_MESSAGE_CHARS} characters",
                              "ts": time.time()})
                return
            self.server.broadcast(
                {"type": "chat", "from": self.username, "text": text,
                 "ts": time.time()}
            )
            LOGGER.info("relayed %d chars from %r to %d recipient(s)",
                        len(text), self.username, self.server.online_count())
        elif kind == "command" and message.get("name") == "users":
            self.enqueue({"type": "users", "users": self.server.online_users(),
                          "ts": time.time()})
        elif kind == "quit":
            self.server.drop_session(self, "left normally")

    def close(self) -> None:
        self._stop.set()
        self._ack_event.set()
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass

    @property
    def stopped(self) -> bool:
        return self._stop.is_set()


# --------------------------------------------------------------------------
# Server
# --------------------------------------------------------------------------
class ChatServer:
    def __init__(self, host: str, port: int, users: UserStore) -> None:
        self.host = host
        self.port = port
        self.users = users
        self.socket: Optional[socket.socket] = None
        self.sessions: Dict[int, Session] = {}
        self.pending: Dict[tuple, PendingHandshake] = {}
        self.recent_auth: Dict[tuple, tuple[float, bytes]] = {}
        self.failures: Dict[tuple, list[float]] = {}
        self._lock = threading.Lock()
        self._stopping = threading.Event()
        self._last_sweep = 0.0

    # -- helpers -----------------------------------------------------------
    def online_count(self) -> int:
        with self._lock:
            return len(self.sessions)

    def online_users(self) -> list[str]:
        with self._lock:
            return sorted(session.username for session in self.sessions.values())

    def _is_blocked(self, addr: tuple) -> bool:
        with self._lock:
            attempts = [t for t in self.failures.get(addr, [])
                        if time.monotonic() - t < FAILURE_WINDOW]
            self.failures[addr] = attempts
            if len(attempts) >= FAILURE_LIMIT:
                if time.monotonic() - attempts[-1] < BLOCK_TIME:
                    return True
                self.failures[addr] = []
            return False

    def _record_failure(self, addr: tuple) -> None:
        with self._lock:
            self.failures.setdefault(addr, []).append(time.monotonic())

    def _clear_failures(self, addr: tuple) -> None:
        with self._lock:
            self.failures.pop(addr, None)

    # -- lifecycle ---------------------------------------------------------
    def serve_forever(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.settimeout(0.5)
        self.socket = sock
        self.port = sock.getsockname()[1]
        LOGGER.info("SCP/UDP 2.0 server listening on %s:%d", self.host, self.port)
        LOGGER.info("AES-256-CTR + HMAC-SHA256; KEX: DH-2048 (RFC 3526)")
        try:
            while not self._stopping.is_set():
                try:
                    data, addr = sock.recvfrom(scp.MAX_FRAME)
                except (socket.timeout, TimeoutError):
                    self._sweep()
                    continue
                except ConnectionResetError:
                    # Windows reports ICMP port-unreachable from a client that
                    # closed its UDP socket; it is not fatal for the server.
                    continue
                except OSError:
                    if self._stopping.is_set():
                        break
                    raise
                try:
                    self._handle_datagram(data, addr)
                except Exception:  # never let one bad datagram kill the server
                    LOGGER.exception("unexpected error handling datagram from %s", addr)
                self._sweep()
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        if self._stopping.is_set():
            return
        self._stopping.set()
        LOGGER.info("shutting down server")
        if self.socket:
            try:
                self.socket.close()
            except OSError:
                pass
        with self._lock:
            sessions = list(self.sessions.values())
            self.sessions.clear()
        for session in sessions:
            session.close()

    # -- datagram routing --------------------------------------------------
    def _handle_datagram(self, data: bytes, addr: tuple) -> None:
        try:
            packet = scp.parse_packet(data)
        except scp.ProtocolError as exc:
            LOGGER.debug("dropping malformed datagram from %s: %s", addr, exc)
            return

        if packet.ptype == scp.PKT_HELLO:
            self._handle_hello(packet, data, addr)
        elif packet.ptype == scp.PKT_CLIENT_KEY:
            self._handle_client_key(packet, data, addr)
        elif packet.ptype in scp.HANDSHAKE_TYPES:
            LOGGER.debug("ignoring %s out of context from %s", packet.ptype, addr)
        else:
            with self._lock:
                session = self.sessions.get(packet.session)
            if session is None or session.addr != addr:
                LOGGER.debug("dropping %s for unknown session %016x from %s",
                             packet.ptype, packet.session, addr)
                return
            session.handle(packet, data)

    # -- handshake ---------------------------------------------------------
    def _handle_hello(self, packet: scp.Packet, data: bytes, addr: tuple) -> None:
        if self._is_blocked(addr):
            LOGGER.warning("ignoring blocked handshake from %s", addr)
            return
        try:
            hello = scp.decode_json(packet.payload)
            username = hello["user"]
            cnonce = bytes.fromhex(hello["cnonce"])
        except (scp.ProtocolError, KeyError, ValueError):
            LOGGER.debug("malformed HELLO from %s", addr)
            return
        if not isinstance(username, str) or not USERNAME_RE.match(username):
            return
        if len(cnonce) != 32:
            return
        if str(hello.get("version", "")).split(".")[0] != "2":
            LOGGER.debug("HELLO with unsupported version from %s", addr)
            return

        key = (addr, cnonce)
        with self._lock:
            pending = self.pending.get(key)
        if pending:
            # Retransmitted HELLO: reply with the cached SERVER_HELLO.
            try:
                self.socket.sendto(pending.reply_datagram, addr)
            except OSError:
                pass
            return

        salt, verifier = self.users.credentials(username)
        private, public = scp.generate_dh_keypair()
        server_nonce = secrets.token_bytes(32)
        with self._lock:
            while True:
                session_id = int.from_bytes(secrets.token_bytes(8), "big")
                if session_id and session_id not in self.sessions:
                    break

        reply = {
            "type": "hello_reply",
            "version": "2.0",
            "snonce": server_nonce.hex(),
            "salt": salt.hex(),
            "dh_pub": format(public, "x"),
            "group": "rfc3526-group14",
            "session": f"{session_id:016x}",
            "server": "SecuChat-UDP/2.0",
        }
        reply_payload = scp.canonical_json(reply)
        reply_datagram = scp.build_packet(
            scp.PKT_HELLO_REPLY, reply_payload, session=session_id
        )
        pending = PendingHandshake(
            username=username,
            addr=addr,
            cnonce=cnonce,
            hello_payload=packet.payload,
            reply_payload=reply_payload,
            reply_datagram=reply_datagram,
            private=private,
            server_public=public,
            server_nonce=server_nonce,
            session_id=session_id,
            created=time.monotonic(),
        )
        with self._lock:
            self.pending[key] = pending
        try:
            self.socket.sendto(reply_datagram, addr)
        except OSError:
            return
        LOGGER.info("HELLO from %r at %s:%d (session %016x)",
                    username, addr[0], addr[1], session_id)

    def _handle_client_key(self, packet: scp.Packet, data: bytes, addr: tuple) -> None:
        try:
            message = scp.decode_json(packet.payload)
            cnonce = bytes.fromhex(str(message.get("cnonce", "")))
            peer_public = int(str(message.get("dh_pub", "")), 16)
            client_auth = bytes.fromhex(str(message.get("auth", "")))
        except (scp.ProtocolError, ValueError):
            LOGGER.debug("malformed CLIENT_KEY from %s", addr)
            return
        if len(cnonce) != 32 or len(client_auth) != 32:
            return

        key = (addr, cnonce)
        with self._lock:
            cached = self.recent_auth.get(key)
        if cached and time.monotonic() - cached[0] < AUTH_CACHE_TTL:
            # AUTH_RESULT was lost: resend the cached decision.
            try:
                self.socket.sendto(cached[1], addr)
            except OSError:
                pass
            return

        with self._lock:
            pending = self.pending.get(key)
        if pending is None:
            LOGGER.debug("CLIENT_KEY without a matching HELLO from %s", addr)
            return
        if packet.session != pending.session_id:
            LOGGER.warning("session id mismatch from %s", addr)
            return
        if time.monotonic() - pending.created > PENDING_TTL:
            with self._lock:
                self.pending.pop(key, None)
            return

        salt_verifier = self.users.credentials(pending.username)[1]
        try:
            shared = scp.dh_shared_secret(pending.private, peer_public)
        except scp.HandshakeError:
            self._send_auth_result(pending, False, "invalid key exchange")
            with self._lock:
                self.pending.pop(key, None)
            return
        keys = scp.derive_session_keys(shared, pending.cnonce, pending.server_nonce)
        transcript = scp.transcript_digest(
            [pending.hello_payload, pending.reply_payload]
        )
        expected = scp.auth_proof(
            salt_verifier, transcript, format(peer_public, "x")
        )
        if not hmac.compare_digest(client_auth, expected):
            self._send_auth_result(pending, False, "invalid username or password")
            self._record_failure(addr)
            with self._lock:
                self.pending.pop(key, None)
            LOGGER.warning("AUTH FAILED user=%r from=%s:%d",
                           pending.username, addr[0], addr[1])
            return

        if self.online_count() >= MAX_CLIENTS:
            self._send_auth_result(pending, False, "server is full")
            return

        with self._lock:
            duplicate = any(
                session.username == pending.username
                for session in self.sessions.values()
            )
        if duplicate:
            self._send_auth_result(pending, False, "username already connected")
            with self._lock:
                self.pending.pop(key, None)
            LOGGER.warning("duplicate login refused for %r from %s",
                           pending.username, addr)
            return

        session = Session(self, addr, pending.username, pending.session_id, keys)
        with self._lock:
            self.sessions[session.session_id] = session
            self.pending.pop(key, None)
        self._clear_failures(addr)
        session.start()

        result = {
            "type": "auth_result",
            "ok": True,
            "version": "2.0",
            "server_proof": scp.server_proof(keys["s2c_mac"], transcript).hex(),
            "fingerprint": scp.short_fingerprint(pending.server_public),
            "motd": "Welcome to SecuChat - messages are protected with AES-256.",
        }
        result_payload = scp.canonical_json(result)
        result_datagram = scp.build_packet(
            scp.PKT_AUTH_RESULT, result_payload, session=session.session_id
        )
        with self._lock:
            self.recent_auth[key] = (time.monotonic(), result_datagram)
        try:
            self.socket.sendto(result_datagram, addr)
        except OSError:
            pass

        LOGGER.info(
            "AUTH OK user=%r from=%s:%d sid=%016x fingerprint=%s",
            session.username, addr[0], addr[1], session.session_id,
            scp.short_fingerprint(pending.server_public),
        )
        session.enqueue({
            "type": "system",
            "text": f"You are connected as {session.username}.",
            "ts": time.time(),
        })
        self.broadcast(
            {"type": "system", "text": f"{session.username} joined the chat",
             "ts": time.time()},
            exclude=session.username,
        )
        LOGGER.info("user %r joined (%d online)", session.username, self.online_count())

    def _send_auth_result(
        self, pending: PendingHandshake, ok: bool, reason: str
    ) -> None:
        result: dict = {"type": "auth_result", "ok": ok}
        if not ok:
            result["reason"] = reason
        datagram = scp.build_packet(
            scp.PKT_AUTH_RESULT,
            scp.canonical_json(result),
            session=pending.session_id,
        )
        try:
            self.socket.sendto(datagram, pending.addr)
        except OSError:
            pass
        # Cache failures too: a lost AUTH_RESULT must not strand the client.
        with self._lock:
            self.recent_auth[(pending.addr, pending.cnonce)] = (
                time.monotonic(), datagram
            )

    # -- broadcast and removal --------------------------------------------
    def broadcast(self, message: dict, exclude: Optional[str] = None) -> None:
        with self._lock:
            targets = [session for session in self.sessions.values()
                       if session.username != exclude]
        for session in targets:
            session.enqueue(message)

    def drop_session(self, session: Session, reason: str) -> None:
        with self._lock:
            if self.sessions.get(session.session_id) is not session:
                return
            del self.sessions[session.session_id]
        session.close()
        LOGGER.info("user %r disconnected: %s (%d online)",
                    session.username, reason, self.online_count())
        self.broadcast(
            {"type": "system", "text": f"{session.username} left the chat",
             "ts": time.time()},
            exclude=session.username,
        )

    def _sweep(self) -> None:
        now = time.monotonic()
        if now - self._last_sweep < 2.0:
            return
        self._last_sweep = now
        with self._lock:
            expired = [session for session in self.sessions.values()
                       if now - session.last_activity > scp.IDLE_TIMEOUT]
        for session in expired:
            self.drop_session(session, "idle timeout")

        with self._lock:
            for key, pending in list(self.pending.items()):
                if now - pending.created > PENDING_TTL:
                    del self.pending[key]
            for key, (timestamp, _) in list(self.recent_auth.items()):
                if now - timestamp > AUTH_CACHE_TTL:
                    del self.recent_auth[key]
            for addr, attempts in list(self.failures.items()):
                recent = [t for t in attempts if now - t < FAILURE_WINDOW]
                if recent:
                    self.failures[addr] = recent
                else:
                    del self.failures[addr]


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------
def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SecuChat SCP/UDP 2.0 server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=scp.DEFAULT_PORT)
    parser.add_argument("--users", default="server/users.json")
    parser.add_argument("--verbose", action="store_true")
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        stream=sys.stdout,
    )
    users = UserStore(Path(args.users))
    if not Path(args.users).exists():
        LOGGER.warning(
            "user database %s not found; create accounts with "
            "python server/manage_users.py add <name>", args.users,
        )
    server = ChatServer(args.host, args.port, users)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        LOGGER.info("interrupted by user")
    finally:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
