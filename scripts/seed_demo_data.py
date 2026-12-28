"""CLI to idempotently populate or cleanly remove CYBERSEV Demo Organization showcase data.

No credentials are hardcoded in this script. To attach/create a demo admin user at runtime:
  - Set `CYBERSEV_DEMO_ADMIN_PASSWORD` in your environment, OR enter it interactively when prompted.
  - Or run after registering `CYBERSEV Demo Organization` / passing `--admin-email`.
"""
import argparse
import getpass
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.app.db.init_db import init_database
from backend.app.db.session import SessionLocal
from backend.app.services.demo_seed_service import (
    cleanup_demo_data,
    ensure_demo_organization,
    ensure_demo_user,
    get_demo_summary,
    seed_demo_data,
)


def main():
    parser = argparse.ArgumentParser(description="CYBERSEV-AI Demo Data Seeding & Cleanup Tool")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--seed", action="store_true", help="Populate CYBERSEV Demo Organization idempotently (default)")
    group.add_argument("--cleanup", action="store_true", help="Remove all demo data belonging to CYBERSEV Demo Organization")
    group.add_argument("--summary", action="store_true", help="Print current CYBERSEV Demo Organization database counts")

    parser.add_argument("--delete-org", action="store_true", help="With --cleanup, also delete demo organization & demo users")
    parser.add_argument("--admin-email", type=str, default=None, help="Runtime email for demo org admin account")
    parser.add_argument("--admin-name", type=str, default="Demo Security Administrator", help="Full name for demo admin")
    parser.add_argument(
        "--create-admin",
        action="store_true",
        help="Create demo admin user using CYBERSEV_DEMO_ADMIN_PASSWORD env var or interactive prompt",
    )
    args = parser.parse_args()

    init_database(seed_demo_data=False)
    db = SessionLocal()
    try:
        if args.summary:
            print(json.dumps(get_demo_summary(db), indent=2))
            return

        if args.cleanup:
            res = cleanup_demo_data(db, remove_org_and_users=args.delete_org)
            print(json.dumps(res, indent=2))
            return

        ensure_demo_organization(db)
        actor = None
        if args.create_admin:
            if not args.admin_email:
                raise SystemExit("--admin-email is required when using --create-admin.")
            pw = os.getenv("CYBERSEV_DEMO_ADMIN_PASSWORD") or getpass.getpass(
                f"Enter runtime password for demo admin ({args.admin_email}): "
            )
            if len(pw) < 8:
                raise SystemExit("Password must be at least 8 characters.")
            actor = ensure_demo_user(db, email=args.admin_email, password=pw, full_name=args.admin_name)
        elif args.admin_email:
            from backend.app.db.models import UserRecord

            actor = db.query(UserRecord).filter(UserRecord.email == args.admin_email.strip().lower()).first()
            if not actor:
                raise SystemExit(
                    f"User '{args.admin_email}' not found. Register first or pass --create-admin."
                )

        res = seed_demo_data(db, SessionLocal, actor_user=actor)
        print(json.dumps(res, indent=2))
    finally:
        db.close()


if __name__ == "__main__":
    main()
