#!/usr/bin/env python3
"""
Provision VerityFlux login users.

    python manage_users.py add --email a@b.com [--role admin|analyst] [--org acme]
    python manage_users.py list
    python manage_users.py disable --email a@b.com
    python manage_users.py enable  --email a@b.com
    python manage_users.py hash          # bcrypt hash for VERITYFLUX_BOOTSTRAP_ADMIN_PASSWORD_HASH
    python manage_users.py mfa-enroll --email a@b.com   # authenticator-app codes (TOTP)
    python manage_users.py mfa-reset  --email a@b.com   # lost device: remove MFA

MFA policy at login: VERITYFLUX_REQUIRE_MFA=off|admins|all (default: admins in production, off otherwise).
An account that has enrolled always needs its code, whatever the policy.

Uses the same backend as the API: PostgreSQL when VERITYFLUX_DB_DSN is set,
otherwise the JSON file at VERITYFLUX_USER_STORE_PATH (default data/users.json).
Passwords are read from the terminal, never from arguments.
"""

import argparse
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from core import user_store
from core.doc_store import build_doc_store


def _store():
    def _no_tenant(*_):
        raise RuntimeError("user store is global")
    return build_doc_store(
        global_path_fn=lambda name: user_store.user_store_path(),
        tenant_path_fn=_no_tenant,
        iter_tenant_paths_fn=lambda name: [],
    )


def _read_password() -> str:
    first = getpass.getpass("Password: ")
    if first != getpass.getpass("Confirm:  "):
        sys.exit("Passwords do not match.")
    return first


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    add = sub.add_parser("add")
    add.add_argument("--email", required=True)
    add.add_argument("--org", default="default")
    add.add_argument("--role", default="analyst", choices=user_store.ROLES)
    sub.add_parser("list")
    for name in ("disable", "enable"):
        sub.add_parser(name).add_argument("--email", required=True)
    sub.add_parser("hash")
    for name in ("mfa-enroll", "mfa-reset"):
        sub.add_parser(name).add_argument("--email", required=True)
    args = parser.parse_args()

    if args.cmd == "hash":
        password = _read_password()
        if len(password) < user_store.MIN_PASSWORD_LENGTH:
            sys.exit(f"Password must be at least {user_store.MIN_PASSWORD_LENGTH} characters.")
        print(user_store.hash_password(password))
        return

    store = _store()
    print(f"[backend: {store.backend}]", file=sys.stderr)
    try:
        if args.cmd == "add":
            user = user_store.add_user(store, args.email, _read_password(), args.org, args.role)
            print(f"Added {user['email']} ({user['role']}, org {user['organization_id']}, id {user['user_id']})")
        elif args.cmd == "list":
            for u in user_store.list_users(store):
                state = "disabled" if u.get("disabled") else "active"
                mfa_state = "mfa" if u.get("mfa_enabled") else "no-mfa"
                print(f"{u['email']:32s} {u['role']:8s} {u['organization_id']:16s} {state:8s} {mfa_state}")
        elif args.cmd == "mfa-enroll":
            from core import mfa
            secret = mfa.new_secret()
            print("Add this account to your authenticator app, by pasting the link into a QR generator")
            print("you trust offline, or by typing the key in manually (time-based, 6 digits, 30 seconds):\n")
            print(f"  link: {mfa.provisioning_uri(secret, args.email.strip().lower())}")
            print(f"  key:  {secret}\n")
            codes = user_store.enroll_mfa(store, args.email, secret, input("Code shown in the app: "))
            print("\nMFA is on. Recovery codes, each works once if you lose the device.")
            print("Store them in your password manager now; they won't be shown again:\n")
            for code in codes:
                print(f"  {code}")
        elif args.cmd == "mfa-reset":
            user_store.reset_mfa(store, args.email)
            print(f"{args.email}: MFA removed")
        else:
            user_store.set_disabled(store, args.email, disabled=(args.cmd == "disable"))
            print(f"{args.email}: {args.cmd}d")
    except ValueError as exc:
        sys.exit(str(exc))


if __name__ == "__main__":
    main()
