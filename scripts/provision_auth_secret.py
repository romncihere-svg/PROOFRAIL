"""Standalone Deployment CLI for PROOFRAIL Internal Authorization Secrets.

Usage:
    python scripts/provision_auth_secret.py generate
    python scripts/provision_auth_secret.py list-keys
    python scripts/provision_auth_secret.py provision --key-id v1 [--secret <secret>]
    python scripts/provision_auth_secret.py rotate --new-key-id v2 [--new-secret <secret>] [--retire-old-key-id v1 | --retire-all-other-keys]
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys

from sqlalchemy.ext.asyncio import create_async_engine

from proofrail.core.config import Settings
from proofrail.identity.secrets import (
    generate_auth_secret,
    list_internal_auth_keys,
    provision_internal_auth_secret,
    rotate_internal_auth_secret,
)


def _get_migration_async_url() -> str:
    """Build async migration connection URL from settings."""
    settings = Settings()
    # Replace psycopg driver with asyncpg for async execution
    sync_url = settings.migration_database_url
    if "postgresql+psycopg://" in sync_url:
        return sync_url.replace("postgresql+psycopg://", "postgresql+asyncpg://")
    if "postgresql://" in sync_url and "+asyncpg" not in sync_url:
        return sync_url.replace("postgresql://", "postgresql+asyncpg://")
    return sync_url


async def main() -> None:
    parser = argparse.ArgumentParser(description="PROOFRAIL Authorization Secret Provisioning CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Generate
    subparsers.add_parser(
        "generate", help="Generate a cryptographically random authorization secret"
    )

    # List keys
    subparsers.add_parser("list-keys", help="List metadata for all provisioned authorization keys")

    # Provision
    prov_parser = subparsers.add_parser(
        "provision", help="Provision an internal authorization secret into the database"
    )
    default_key_id = os.environ.get("INTERNAL_AUTH_KEY_ID") or os.environ.get(
        "PROOFRAIL_INTERNAL_AUTH_KEY_ID"
    )
    prov_parser.add_argument(
        "--key-id",
        required=default_key_id is None,
        default=default_key_id,
        help="Unique key identifier (e.g. v1, prod_2026_11; defaults to INTERNAL_AUTH_KEY_ID env var)",
    )
    prov_parser.add_argument(
        "--secret",
        help="Secret value (if omitted, reads from INTERNAL_AUTH_SECRET or PROOFRAIL_INTERNAL_AUTH_SECRET env var)",
    )

    # Rotate
    rot_parser = subparsers.add_parser(
        "rotate", help="Rotate authorization secret with optional retirement of older keys"
    )
    rot_parser.add_argument("--new-key-id", required=True, help="New active key identifier")
    rot_parser.add_argument(
        "--new-secret",
        help="New secret value (if omitted, reads from INTERNAL_AUTH_SECRET or PROOFRAIL_INTERNAL_AUTH_SECRET env var)",
    )
    rot_group = rot_parser.add_mutually_exclusive_group()
    rot_group.add_argument("--retire-old-key-id", help="Key identifier to deactivate immediately")
    rot_group.add_argument(
        "--retire-all-other-keys",
        action="store_true",
        help="Deactivate all existing active keys other than new-key-id immediately",
    )

    args = parser.parse_args()

    if args.command == "generate":
        gen_secret = generate_auth_secret()
        sys.stdout.write(f"{gen_secret}\n")
        return

    mig_url = _get_migration_async_url()
    engine = create_async_engine(mig_url, echo=False)

    try:
        async with engine.begin() as conn:
            if args.command == "list-keys":
                keys = await list_internal_auth_keys(conn)
                if not keys:
                    sys.stdout.write("No internal authorization keys found in database.\n")
                    return

                header = f"{'KEY ID':<24} | {'ACTIVE':<8} | {'CREATED AT':<30} | {'RETIRED AT':<30}"
                sep = "-" * len(header)
                sys.stdout.write(f"{header}\n{sep}\n")
                for k in keys:
                    act_str = "YES" if k["is_active"] else "NO"
                    created: str = str(k["created_at"]) if k["created_at"] else "-"
                    retired: str = str(k["retired_at"]) if k["retired_at"] else "-"
                    sys.stdout.write(
                        f"{k['key_id']:<24} | {act_str:<8} | {created:<30} | {retired:<30}\n"
                    )

            elif args.command == "provision":
                prov_secret: str | None = (
                    args.secret
                    or os.environ.get("INTERNAL_AUTH_SECRET")
                    or os.environ.get("PROOFRAIL_INTERNAL_AUTH_SECRET")
                )
                if not prov_secret:
                    sys.stderr.write(
                        "ERROR: Secret must be provided via --secret or INTERNAL_AUTH_SECRET environment variable.\n"
                        "Automatic generation during provisioning is prohibited to prevent uncoordinated database state.\n"
                    )
                    sys.exit(1)

                await provision_internal_auth_secret(conn, args.key_id, prov_secret, is_active=True)
                sys.stdout.write(
                    f"SUCCESS: Provisioned authorization secret for key_id '{args.key_id}' (active=True).\n"
                )

            elif args.command == "rotate":
                new_sec: str | None = (
                    args.new_secret
                    or os.environ.get("INTERNAL_AUTH_SECRET")
                    or os.environ.get("PROOFRAIL_INTERNAL_AUTH_SECRET")
                )
                if not new_sec:
                    sys.stderr.write(
                        "ERROR: Secret must be provided via --new-secret or INTERNAL_AUTH_SECRET environment variable.\n"
                        "Automatic generation during rotation is prohibited to prevent uncoordinated database state.\n"
                    )
                    sys.exit(1)

                await rotate_internal_auth_secret(
                    conn,
                    args.new_key_id,
                    new_sec,
                    retire_old_key_id=args.retire_old_key_id,
                    retire_all_other_keys=args.retire_all_other_keys,
                )
                retirement_desc = (
                    "All other keys retired"
                    if args.retire_all_other_keys
                    else f"Retired key '{args.retire_old_key_id}'"
                    if args.retire_old_key_id
                    else "None (overlapping transition active)"
                )
                sys.stdout.write(
                    f"SUCCESS: Rotated authorization secret to key_id '{args.new_key_id}'. "
                    f"Retirement status: {retirement_desc}.\n"
                )
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
