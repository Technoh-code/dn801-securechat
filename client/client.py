#!/usr/bin/env python3
"""SecuChat UDP client: SCP/UDP 2.0 with Diffie-Hellman and AES-256.

The client performs a retransmitted handshake over UDP, verifies the server's
proof, then runs a receive thread, a stop-and-wait send thread and a keepalive
thread.  The password never leaves the machine; only an HMAC proof is sent.

Run with:
    python client/client.py --host 127.0.0.1 --port 9009 --user alice
"""

from __future__ import annotations

import argparse
import getpass
import hmac
import os
import queue
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import protocol as scp  # noqa: E402

HELP_TEXT = """Commands:
  /users    list everyone who is online
  /help     show this help
  /quit     leave the chat
Anything else is sent to every connected user."""


class ChatClient:
    def __init__(
        self,
        host: str,
        port: int,
        username: str,
        verbose: bool = False,
    ) -> None:
        self.host = host
        self.port = port
        self.username = username
        self.verbose = verbose
        self.sock: Optional[socket.socket] = None
        self.keys: Optional[scp.SessionKeys] = None
        self.session_id = 0
        self.server_fingerprint = ""
        self._queue: queue.Queue = queue.Queue()
        self._stop = threading.Event()
        self._ack_event = threading.Event()
        self._ack_lock = threading.Lock()
        self._awaiting_seq = 0
        self.last_recv_seq = 0
        self.next_send_seq = 1
        self._print_lock = threading.Lock()
        self._server_addr: Optional[tuple] = None
        self.inbox: queue.Queue = queue.Queue()

    # -- output ------------------------------------------------------------
    def _info(self, text: str) -> None:
        with self._print_lock:
            print(f"[*] {text}", flush=True)

    def _error(self, text: str) -> None:
        with self._print_lock:
            print(f"[!] {text}", flush=True)

    def _show(self, text: str) -> None:
        with self._print_lock:
            print(text, flush=True)

    # -- connection and handshake -----------------------------------------
    def connect(self) -> None:
        self._info(f"Connecting to {self.host}:{self.port} ...")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect((self.host, self.port))
        self._server_addr = (self.host, self.port)
        self.sock = sock
        self._info("UDP socket ready")

    def _exchange(
        self,
        datagram: bytes,
        expected_type: int,
        label: str,
        attempts: int = scp.HANDSHAKE_ATTEMPTS,
    ) -> scp.Packet:
        """Send a handshake datagram and wait, retransmitting on packet loss."""
        assert self.sock is not None
        last_error = ""
        for attempt in range(1, attempts + 1):
            try:
                self.sock.send(datagram)
            except OSError as exc:
                raise scp.HandshakeError(f"send failed: {exc}") from exc
            deadline = time.monotonic() + scp.HANDSHAKE_RETRY_TIMEOUT
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.sock.settimeout(remaining)
                try:
                    data = self.sock.recv(scp.MAX_FRAME)
                except (socket.timeout, TimeoutError):
                    break
                except OSError as exc:
                    # On Windows an ICMP port-unreachable surfaces here; treat
                    # it as a lost datagram and retransmit.
                    last_error = str(exc)
                    break
                try:
                    packet = scp.parse_packet(data)
                except scp.ProtocolError as exc:
                    last_error = str(exc)
                    continue
                if packet.ptype != expected_type:
                    continue
                if expected_type == scp.PKT_HELLO_REPLY:
                    self.session_id = packet.session
                elif packet.session != self.session_id:
                    continue
                return packet
            if self.verbose and attempt < attempts:
                self._info(f"{label} timed out; retransmitting "
                           f"({attempt}/{attempts})")
        detail = f" ({last_error})" if last_error else ""
        raise scp.HandshakeError(
            f"no {label} received after {attempts} attempts{detail}"
        )

    def handshake(self, password: str) -> None:
        assert self.sock is not None
        client_nonce = os.urandom(32)
        hello = {
            "type": "hello",
            "version": "2.0",
            "user": self.username,
            "cnonce": client_nonce.hex(),
            "client": "SecuChat-UDP/2.0",
        }
        hello_payload = scp.canonical_json(hello)
        hello_datagram = scp.build_packet(scp.PKT_HELLO, hello_payload)
        if self.verbose:
            self._info(f"HELLO sent for user {self.username!r}")
        reply_packet = self._exchange(
            hello_datagram, scp.PKT_HELLO_REPLY, "SERVER_HELLO"
        )

        reply = scp.decode_json(reply_packet.payload)
        if str(reply.get("version", "")).split(".")[0] != "2":
            raise scp.HandshakeError("server speaks an incompatible version")
        if reply.get("group") != "rfc3526-group14":
            raise scp.HandshakeError("server selected an unsupported DH group")
        if reply.get("session") not in (None, f"{self.session_id:016x}"):
            raise scp.HandshakeError("server session id mismatch")
        try:
            server_nonce = bytes.fromhex(str(reply["snonce"]))
            salt = bytes.fromhex(str(reply["salt"]))
            server_public = int(str(reply["dh_pub"]), 16)
        except (KeyError, ValueError) as exc:
            raise scp.HandshakeError("malformed SERVER_HELLO") from exc
        if len(server_nonce) != 32 or len(salt) != 16:
            raise scp.HandshakeError("malformed nonce or salt in SERVER_HELLO")
        self.server_fingerprint = scp.short_fingerprint(server_public)
        if self.verbose:
            self._info("SERVER_HELLO received (DH group 14, 2048-bit)")

        private, public = scp.generate_dh_keypair()
        shared = scp.dh_shared_secret(private, server_public)
        keys = scp.derive_session_keys(shared, client_nonce, server_nonce)
        transcript = scp.transcript_digest([hello_payload, reply_packet.payload])
        verifier = scp.password_verifier(password, salt)
        proof = scp.auth_proof(verifier, transcript, format(public, "x"))
        client_key = {
            "type": "client_key",
            "cnonce": client_nonce.hex(),
            "dh_pub": format(public, "x"),
            "auth": proof.hex(),
        }
        key_datagram = scp.build_packet(
            scp.PKT_CLIENT_KEY, scp.canonical_json(client_key),
            session=self.session_id,
        )
        if self.verbose:
            self._info("CLIENT_KEY sent; shared secret derived with HKDF-SHA256")
        result_packet = self._exchange(
            key_datagram, scp.PKT_AUTH_RESULT, "AUTH_RESULT"
        )
        result = scp.decode_json(result_packet.payload)
        if not result.get("ok"):
            raise scp.AuthError(str(result.get("reason", "authentication failed")))

        expected = scp.server_proof(keys["s2c_mac"], transcript)
        try:
            received = bytes.fromhex(str(result.get("server_proof", "")))
        except ValueError as exc:
            raise scp.HandshakeError("malformed server proof") from exc
        if not hmac.compare_digest(received, expected):
            raise scp.HandshakeError("server failed authentication (bad proof)")

        self.keys = scp.SessionKeys.for_client(keys)
        if self.verbose:
            if result.get("fingerprint") not in (None, self.server_fingerprint):
                raise scp.HandshakeError("server key fingerprint mismatch")
            self._info(f"AUTH OK - server key fingerprint {self.server_fingerprint}")
            self._info("Secure channel ready: AES-256-CTR + HMAC-SHA256")
        motd = result.get("motd")
        if motd:
            self._show(f"[*] {motd}")
        self.sock.settimeout(0.5)

    # -- reliable outbound path -------------------------------------------
    def send_message(self, message: dict) -> None:
        if not self._stop.is_set():
            self._queue.put(message)

    def _send_loop(self) -> None:
        assert self.sock is not None and self.keys is not None
        sock = self.sock
        while not self._stop.is_set():
            try:
                message = self._queue.get(timeout=1.0)
            except queue.Empty:
                continue
            if message is None:
                break
            seq = self.next_send_seq
            self.next_send_seq += 1
            if self.next_send_seq > 0xFFFFFFFF:
                self.next_send_seq = 1
            datagram = self.keys.seal(self.session_id, seq, message)
            with self._ack_lock:
                self._awaiting_seq = seq
                self._ack_event.clear()
            delivered = False
            for _ in range(scp.MAX_RETRANSMITS):
                try:
                    sock.send(datagram)
                except OSError as exc:
                    self._error(f"send failed: {exc}")
                    break
                if self._ack_event.wait(scp.RETRANSMIT_TIMEOUT):
                    delivered = True
                    break
                if self._stop.is_set():
                    break
            if not delivered and not self._stop.is_set():
                self._error("message was not acknowledged after 5 attempts")

    # -- inbound path ------------------------------------------------------
    def _send_control(self, ptype: int, ack: int = 0) -> None:
        assert self.sock is not None and self.keys is not None
        try:
            datagram = scp.build_packet(
                ptype, session=self.session_id, ack=ack,
                mac_key=self.keys.send_mac,
            )
            self.sock.send(datagram)
        except OSError:
            pass

    def _receive_loop(self) -> None:
        assert self.sock is not None and self.keys is not None
        sock = self.sock
        while not self._stop.is_set():
            try:
                data = sock.recv(scp.MAX_FRAME)
            except (socket.timeout, TimeoutError):
                continue
            except ConnectionResetError:
                continue  # Windows ICMP port-unreachable; keep listening
            except OSError:
                break
            try:
                packet = scp.parse_packet(data)
                scp.verify_tag(data, self.keys.recv_mac)
            except scp.ProtocolError as exc:
                if self.verbose:
                    self._error(f"rejected datagram: {exc}")
                continue
            if packet.session != self.session_id:
                continue

            if packet.ptype == scp.PKT_ACK:
                with self._ack_lock:
                    if packet.ack == self._awaiting_seq:
                        self._ack_event.set()
            elif packet.ptype == scp.PKT_DATA:
                if packet.seq <= self.last_recv_seq:
                    self._send_control(scp.PKT_ACK, self.last_recv_seq)
                    continue
                if packet.seq != self.last_recv_seq + 1:
                    self._send_control(scp.PKT_ACK, self.last_recv_seq)
                    continue
                self.last_recv_seq = packet.seq
                self._send_control(scp.PKT_ACK, packet.seq)
                try:
                    message = self.keys.open(packet, data)
                except scp.ProtocolError as exc:
                    self._error(f"cannot decrypt message: {exc}")
                    continue
                self._display(message)
            elif packet.ptype == scp.PKT_PING:
                self._send_control(scp.PKT_PONG)
            elif packet.ptype == scp.PKT_PONG:
                pass
            elif packet.ptype == scp.PKT_BYE:
                self._info("server closed the session")
                self._stop.set()
                break

    def _display(self, message: dict) -> None:
        self.inbox.put(message)
        kind = message.get("type")
        if kind == "chat":
            stamp = time.strftime(
                "%H:%M:%S", time.localtime(message.get("ts", time.time()))
            )
            self._show(f"[{stamp}] {message.get('from')}: {message.get('text')}")
        elif kind == "system":
            self._show(f"[*] {message.get('text')}")
        elif kind == "users":
            users = message.get("users", [])
            self._show(f"[*] online ({len(users)}): {', '.join(users)}")
        elif kind == "error":
            self._show(f"[!] {message.get('text')}")
        else:
            self._show(f"[?] {message}")

    def _keepalive_loop(self) -> None:
        while not self._stop.wait(scp.KEEPALIVE_INTERVAL):
            self._send_control(scp.PKT_PING)

    # -- main loop ---------------------------------------------------------
    def start(self) -> None:
        threading.Thread(target=self._send_loop, daemon=True).start()
        threading.Thread(target=self._receive_loop, daemon=True).start()
        threading.Thread(target=self._keepalive_loop, daemon=True).start()

    def run(self) -> None:
        interactive = sys.stdin.isatty()
        try:
            while not self._stop.is_set():
                try:
                    line = input("> " if interactive else "")
                except (EOFError, KeyboardInterrupt):
                    break
                if self._stop.is_set():
                    break
                line = line.rstrip("\r\n")
                if not line.strip():
                    continue
                if line.startswith("/"):
                    command = line.strip().lower()
                    if command in ("/quit", "/exit"):
                        break
                    if command == "/help":
                        self._show(HELP_TEXT)
                        continue
                    if command == "/users":
                        self.send_message({"type": "command", "name": "users"})
                        continue
                    self._error("unknown command; type /help")
                    continue
                self.send_message({"type": "chat", "text": line})
        finally:
            self.close()

    def close(self) -> None:
        if self.sock is None:
            return
        if not self._stop.is_set() and self.keys is not None:
            self._send_control(scp.PKT_BYE)
        self._stop.set()
        self._ack_event.set()
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        sock, self.sock = self.sock, None
        try:
            sock.close()
        except OSError:
            pass
        if self.verbose:
            self._info("Disconnected")


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SecuChat SCP/UDP 2.0 client")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=scp.DEFAULT_PORT)
    parser.add_argument("--user", required=True)
    parser.add_argument("--timeout", type=float, default=5.0,
                        help="initial connection timeout (seconds)")
    parser.add_argument("--verbose", action="store_true",
                        help="print handshake details and fingerprints")
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    client = ChatClient(args.host, args.port, args.user, verbose=args.verbose)
    try:
        client.connect()
    except OSError as exc:
        print(f"[!] could not open socket: {exc}", flush=True)
        return 1

    password = os.environ.get("SECURECHAT_PASSWORD")
    if password is None:
        if not sys.stdin.isatty():
            print("[!] no terminal available: set SECURECHAT_PASSWORD", flush=True)
            client.close()
            return 1
        password = getpass.getpass(f"Password for {args.user}: ")

    try:
        client.handshake(password)
    except scp.AuthError as exc:
        print(f"[!] authentication failed: {exc}", flush=True)
        client.close()
        return 2
    except (scp.ProtocolError, OSError) as exc:
        print(f"[!] handshake failed: {exc}", flush=True)
        client.close()
        return 3

    client.start()
    try:
        client.run()
    except Exception as exc:  # last-resort guard for a clean terminal
        print(f"[!] client error: {exc}", flush=True)
        client.close()
        return 4
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
