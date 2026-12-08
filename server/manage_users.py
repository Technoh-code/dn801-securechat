#!/usr/bin/env python3
"""Create and maintain SecuChat accounts.

Examples:
    python server/manage_users.py add alice
    python server/manage_users.py list
    python server/manage_users.py passwd alice
    python server/manage_users.py remove alice

Only a random salt and a PBKDF2-HMAC-SHA256 verifier are stored; the password
itself never touches the disk.  The server reloads users.json automatically,
so accounts can be managed while it is running.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path
from typing import Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import protocol as scp  # noqa: E402

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
DEFAULT_DB = Path(__file__).resolve().parent / "users.json"


def load_database(path: Path) -> Dict[str, dict]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        users = data.get("users", {})
        if not isinstance(users, dict):
            raise ValueError("'users' must be an object")
        return users
    except (json.JSONDecodeError, ValueError) as exc:
        raise SystemExit(f"error: {path} is not a valid user database: {exc}")


def save_database(path: Path, users: Dict[str, dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps({"users": users}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(temporary, path)  # atomic replace
    try:
        os.chmod(path, 0o600)  # best effort on Windows
    except OSError:
        pass


def read_password(provided: Optional[str]) -> str:
    if provided is not None:
        return provided
    first = getpass.getpass("Password: ")
    if len(first) < 8:
        raise SystemExit("error: password must be at least 8 characters")
    second = getpass.getpass("Repeat password: ")
    if first != second:
        raise SystemExit("error: passwords do not match")
    return first


def command_add(args: argparse.Namespace, users: Dict[str, dict]) -> None:
    if not USERNAME_RE.match(args.username):
        raise SystemExit("error: username must be 1-32 characters (A-Z a-z 0-9 _ . -)")
    if args.username in users:
        raise SystemExit(f"error: user {args.username!r} already exists")
    password = read_password(args.password)
    if len(password) < 8:
        raise SystemExit("error: password must be at least 8 characters")
    salt = scp.new_salt()
    users[args.username] = {
        "salt": salt.hex(),
        "verifier": scp.password_verifier(password, salt).hex(),
        "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    print(f"added user {args.username!r}")


def command_passwd(args: argparse.Namespace, users: Dict[str, dict]) -> None:
    if args.username not in users:
        raise SystemExit(f"error: unknown user {args.username!r}")
    password = read_password(args.password)
    if len(password) < 8:
        raise SystemExit("error: password must be at least 8 characters")
    salt = scp.new_salt()
    users[args.username]["salt"] = salt.hex()
    users[args.username]["verifier"] = scp.password_verifier(password, salt).hex()
    users[args.username]["updated"] = time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
    )
    print(f"password updated for {args.username!r}")


def command_remove(args: argparse.Namespace, users: Dict[str, dict]) -> None:
    if args.username not in users:
        raise SystemExit(f"error: unknown user {args.username!r}")
    del users[args.username]
    print(f"removed user {args.username!r}")


def command_list(args: argparse.Namespace, users: Dict[str, dict]) -> None:
    if not users:
        print("no users defined")
        return
    print(f"{'username':<20} {'created':<22} verifier")
    for name in sorted(users):
        entry = users[name]
        print(f"{name:<20} {entry.get('created', '-'):<22} {entry.get('verifier', '')[:16]}...")


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Manage SecuChat accounts")
    parser.add_argument("--db", default=str(DEFAULT_DB),
                        help=f"user database (default: {DEFAULT_DB})")
    subparsers = parser.add_subparsers(dest="command", required=True)

    add = subparsers.add_parser("add", help="add an account")
    add.add_argument("username")
    add.add_argument("--password", help="password (omit for a secure prompt)")

    change = subparsers.add_parser("passwd", help="change an account password")
    change.add_argument("username")
    change.add_argument("--password", help="password (omit for a secure prompt)")

    remove = subparsers.add_parser("remove", help="delete an account")
    remove.add_argument("username")

    subparsers.add_parser("list", help="list accounts")
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    path = Path(args.db)
    users = load_database(path)

    if args.command == "add":
        command_add(args, users)
    elif args.command == "passwd":
        command_passwd(args, users)
    elif args.command == "remove":
        command_remove(args, users)
    elif args.command == "list":
        command_list(args, users)

    if args.command != "list":
        save_database(path, users)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
