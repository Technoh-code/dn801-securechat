Encrypted UDP Client-Server Application (Diffie-Hellman & AES)
Honours Project (DN801), DUT - May 2026
Ayanda Prince Nxumalo - [REDACTED]


1. REQUIREMENTS
---------------
Python 3.10 or newer. No third-party packages are needed.


2. FILES
--------
client/client.py          Client program (UDP)
server/server.py          Server program (UDP dispatcher)
server/manage_users.py    Account management utility
server/users.json         Demo accounts (alice, bob, carol)
common/protocol.py        SCP/UDP 2.0: framing, AES-256-CTR, DH, HKDF, HMAC
demo/run_demo.py          Automated demonstration
tests/                    Automated tests
docs/report.pdf           Project report
docs/diagrams/            Block diagram and flowcharts
docs/proof/               Proof-of-execution screenshots
README.md                 Project overview


3. CREATE ACCOUNTS (optional - demo accounts already exist)
-----------------------------------------------------------
The bundled accounts alice, bob and carol all use the password:

    demo-pass-2026

To add your own account:

    python server/manage_users.py add <username>
    python server/manage_users.py list
    python server/manage_users.py remove <username>
    python server/manage_users.py passwd <username>


4. START THE SERVER
-------------------
Open a terminal in the project root:

    python server/server.py --host 127.0.0.1 --port 9009

Expected first lines:

    2026-... [INFO] SCP/UDP 2.0 server listening on 127.0.0.1:9009
    2026-... [INFO] AES-256-CTR + HMAC-SHA256; KEX: DH-2048 (RFC 3526)


5. START CLIENTS
----------------
Open one terminal per user (in the project root):

    python client/client.py --user alice --verbose
    python client/client.py --user bob

Enter the password demo-pass-2026 when prompted. Type a message and press
Enter; every connected client receives it.

Commands:
    /users   list online users
    /help    show help
    /quit    disconnect

For non-interactive automation the password can be supplied in the
SECURECHAT_PASSWORD environment variable (Windows command prompt):

    set SECURECHAT_PASSWORD=demo-pass-2026
    python client/client.py --user alice

(PowerShell: $env:SECURECHAT_PASSWORD = "demo-pass-2026")


6. RUN THE AUTOMATED DEMONSTRATION
----------------------------------
    python demo/run_demo.py

This starts the real UDP server and three real clients, runs a scripted
conversation and writes docs/proof/demo_transcript.txt. It exits with code 0
only if all delivery checks pass.


7. RUN THE TESTS
----------------
    python -m unittest discover -s tests -v

Nineteen tests cover AES-256 (FIPS-197 vector), HKDF (RFC 5869 vector),
Diffie-Hellman agreement, packet framing and tamper detection, duplicate and
out-of-order suppression, retransmission timeout, authentication success and
failure, duplicate-login rejection, the /users command and broadcast delivery.


8. HOW THE PROTOCOL HANDLES UDP PROBLEMS
----------------------------------------
Lost datagram        ACK not received -> retransmit (up to 5 attempts)
Duplicate datagram   Sequence number already seen -> re-ACK, do not deliver
Out-of-order packet  Sequence gap -> ACK the last in-order number
Tampered datagram    HMAC-SHA256 check fails -> discard and log
Replay               Sequence/nonce check fails -> discard
Unknown session      No matching session id/address -> discard
Slow client          Unacknowledged messages -> session dropped
Idle client          No traffic for 180 s -> session dropped
Malformed header     Length/version/type check fails -> discard


9. TROUBLESHOOTING
------------------
"authentication failed"     Wrong password, or the account does not exist.
"address already in use"    Choose another --port or stop the old server.
"no SERVER_HELLO received"  The server is not running or the port is wrong.
Firewall prompt on Windows   Allow Python on private networks, or keep the
                             server bound to 127.0.0.1.
