"""Command-line interface for TimeVault."""
from __future__ import annotations

import argparse
import getpass
import json
import sys
import time
from pathlib import Path

from . import __version__
from .store import Vault, VaultError


def _default_db() -> Path:
    return Path.home() / ".timevault" / "vault.db"


def _fmt_ts(ts: float | None) -> str:
    if ts is None:
        return "never"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts)) + " UTC"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="timevault",
        description="Self-destructing secret drops: store once, read N times, then gone.")
    parser.add_argument("--version", action="version", version=f"timevault {__version__}")
    parser.add_argument("--db", default=None, help="vault database path (default: ~/.timevault/vault.db)")
    sub = parser.add_subparsers(dest="cmd")

    p_create = sub.add_parser("create", help="store a secret (stdin or hidden prompt)")
    p_create.add_argument("--ttl", type=float, default=None,
                          help="seconds until expiry/destruction (e.g. 3600)")
    p_create.add_argument("--max-views", type=int, default=None,
                          help="destroy after this many successful reads")
    p_create.add_argument("--label", default="", help="short label shown in listings (not secret-safe: no secrets here)")
    p_create.add_argument("--stdin", action="store_true", help="read secret from stdin")

    p_get = sub.add_parser("get", help="read a secret (consumes one view)")
    p_get.add_argument("entry_id")
    p_get.add_argument("--token", default=None, help="read token (prompted if omitted)")

    p_list = sub.add_parser("list", help="list entries (metadata only)")
    p_list.add_argument("--json", action="store_true")

    p_burn = sub.add_parser("burn", help="destroy an entry immediately")
    p_burn.add_argument("entry_id")

    p_purge = sub.add_parser("purge", help="destroy all expired entries")
    p_purge.add_argument("--json", action="store_true")

    sub.add_parser("demo", help="create a 1-view secret, read it back, show it is gone")

    args = parser.parse_args(argv)
    if not args.cmd:
        parser.print_help()
        return 2

    vault = Vault(args.db or _default_db())
    try:
        if args.cmd == "create":
            if args.stdin:
                secret = sys.stdin.read()
            else:
                secret = getpass.getpass("Secret (hidden): ")
                if getpass.getpass("Again: ") != secret:
                    print("error: entries do not match", file=sys.stderr)
                    return 2
            if not secret:
                print("error: empty secret", file=sys.stderr)
                return 2
            entry_id, token, expires = vault.create(
                secret, ttl_seconds=args.ttl, max_views=args.max_views, label=args.label)
            print("Stored. Save this token now - it is shown once and never stored:")
            print(f"  entry: {entry_id}")
            print(f"  token: {token}")
            print(f"  read:  timevault get {entry_id} --token {token}")
            print(f"  expires: {_fmt_ts(expires)}   max_views: {args.max_views or 'unlimited'}")
            return 0

        if args.cmd == "get":
            token = args.token or getpass.getpass("Token (hidden): ")
            try:
                secret = vault.read(args.entry_id, token)
            except ValueError as e:
                print(f"error: {e}", file=sys.stderr)
                return 1
            except VaultError as e:
                print(f"error: {e}", file=sys.stderr)
                return 1
            print(secret)
            return 0

        if args.cmd == "list":
            entries = vault.list_entries()
            if args.json:
                print(json.dumps([
                    {"id": e.id, "label": e.label, "created_at": e.created_at,
                     "expires_at": e.expires_at, "max_views": e.max_views, "views": e.views}
                    for e in entries], indent=2))
            else:
                if not entries:
                    print("vault is empty")
                for e in entries:
                    print(f"{e.id}  label={e.label or '-'}  views={e.views}"
                          f"/{e.max_views if e.max_views is not None else 'inf'}"
                          f"  expires={_fmt_ts(e.expires_at)}  created={_fmt_ts(e.created_at)}")
            return 0

        if args.cmd == "burn":
            if vault.burn(args.entry_id):
                print(f"burned {args.entry_id}")
                return 0
            print(f"error: no such entry {args.entry_id}", file=sys.stderr)
            return 1

        if args.cmd == "purge":
            n = vault.purge_expired()
            print(json.dumps({"purged": n}) if args.json else f"purged {n} expired entr{'ies' if n != 1 else 'y'}")
            return 0

        if args.cmd == "demo":
            entry_id, token, _ = vault.create(
                "demo-secret: the launch code is PINECONE-42", max_views=1, label="demo")
            print(f"created entry {entry_id} with token {token} (max_views=1)")
            print(f"first read : {vault.read(entry_id, token)}")
            try:
                vault.read(entry_id, token)
                print("second read: STILL THERE (bug!)")
                return 1
            except VaultError as e:
                print(f"second read: gone ({e})")
            print("DEMO PASS: one-view secret destroyed itself.")
            return 0

        return 2
    finally:
        vault.close()


if __name__ == "__main__":
    raise SystemExit(main())
