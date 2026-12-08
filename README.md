# Encrypted UDP Client–Server Application (Diffie–Hellman & AES)
### Honours Project (DN801), DUT — May 2026

**Ayanda Prince Nxumalo — [REDACTED]**

**Topic 33 — Encryption**

Designed and implemented a self-contained client–server network application
over UDP sockets featuring custom message framing, structured state flowcharts
and packet-level error handling.

Integrated Diffie–Hellman key exchange with AES symmetric encryption to
establish secure payload transmission over a connectionless transport layer,
and verified end-to-end execution in Windows terminal environments.

![Architecture](docs/diagrams/block_diagram.png)

## What the project does

SecuChat is a working group-chat system built directly on UDP. Because UDP has
no connections, ordering or delivery guarantees, the project implements its own
**SCP/UDP 2.0** protocol on top of it:

| Layer | Implementation |
|---|---|
| Framing | 22-byte header + payload + 32-byte HMAC tag (max 1200-byte datagram) |
| Session identity | random 64-bit session id bound to the client's IP and port |
| Key exchange | ephemeral Diffie–Hellman, RFC 3526 group 14 (2048-bit) |
| Key derivation | HKDF-SHA256 producing four AES/MAC keys and two CTR nonces |
| Encryption | AES-256-CTR (FIPS 197 implementation, no external libraries) |
| Integrity | HMAC-SHA256, encrypt-then-MAC, over the full datagram |
| Authentication | PBKDF2-HMAC-SHA256 password verifier + HMAC challenge–response |
| Mutual auth | server proves possession of the shared DH secret |
| Reliability | sequence numbers, cumulative ACKs, 5 retransmissions, duplicate suppression |
| Error handling | malformed/oversized datagrams, bad MAC, replay, out-of-order, unknown session, idle timeout, rate limiting |

## Features

- One UDP socket with a single dispatcher thread and one sender thread per session
- Stop-and-wait reliability in both directions with retransmission on packet loss
- Strict per-direction sequence numbers; duplicates are ACKed but never delivered twice
- AES-256-CTR counter block binds session nonce + sequence + block index, so keys are never reused
- Password never crosses the network; unknown users get a dummy salt (no username enumeration)
- Duplicate-login refusal, authentication throttling, 1 MiB receive cap, 900-character messages
- Pure Python 3 standard library only — no pip installs
- Demo harness and 19 automated tests, including FIPS-197 and RFC 5869 test vectors

## Requirements

- Python 3.10 or newer (tested with Python 3.15 on Windows 11)
- No third-party packages

## Quick start

```bash
# 1. Create accounts (users.json already contains alice, bob and carol)
python server/manage_users.py add dave

# 2. Start the server
python server/server.py --host 127.0.0.1 --port 9009

# 3. In two more terminals, start two clients
python client/client.py --host 127.0.0.1 --port 9009 --user alice --verbose
python client/client.py --host 127.0.0.1 --port 9009 --user bob
```

The three demo accounts (`alice`, `bob`, `carol`) all use the password
`demo-pass-2026`.

Client commands: `/users`, `/help`, `/quit`. Any other line is broadcast to
every connected user.

## Project layout

```
securedchat/
├── client/client.py          # interactive UDP client
├── common/protocol.py        # framing, AES-256-CTR, DH, HKDF, HMAC
├── server/server.py          # UDP dispatcher + reliable sessions
├── server/manage_users.py    # account management
├── demo/run_demo.py          # automated three-client demonstration
├── tests/                    # 19 unit, reliability and end-to-end tests
├── docs/                     # diagrams and proof-of-execution captures
└── README.txt                # submission/run instructions
```

## Tests

```bash
python -m unittest discover -s tests -v
```

Coverage includes the FIPS-197 AES-256 vector, the RFC 5869 HKDF vector,
Diffie–Hellman agreement, packet framing and tamper detection, duplicate and
out-of-order suppression, retransmission timeout, successful/failed
authentication, duplicate-login rejection, the `/users` command and broadcast
delivery.

## Automated demonstration

```bash
python demo/run_demo.py
```

This creates a temporary user database, starts the real server and three real
client processes, drives a scripted conversation over UDP, verifies delivery,
and writes `docs/proof/demo_transcript.txt`.

## Security notes and limitations

- SCP/UDP 2.0 encrypts traffic **between each client and the server**. The
  server decrypts and re-encrypts messages, so this is not end-to-end
  encryption; a compromised server can read messages.
- UDP source addresses can be spoofed. The session id and MAC stop off-path
  injection, but on-path attackers can drop packets (a denial of service).
- There is no certificate-based server identity: the server is authenticated by
  the password-derived proof and the DH exchange, so a phishing server that
  knows the password could impersonate the real one.
- This is a teaching implementation and has not been independently audited.
- The demo accounts and password are for marking only.
- The server binds to `127.0.0.1` by default; `--host 0.0.0.0` exposes it.

## Documentation and proof

`docs/diagrams/` contains the block diagram, client and server flowcharts,
the packet-format diagram and the handshake sequence, plus the rendered
proof-of-execution screenshots (`proof_*.png`). The raw terminal captures are
kept in `docs/proof/` for traceability.
