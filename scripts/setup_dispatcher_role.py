"""Provision proofrail_dispatcher role in PostgreSQL for dev/testing."""

import asyncio
import os
import re

import asyncpg


async def main() -> None:
    password = os.environ.get(
        "DISPATCHER_DATABASE_PASSWORD", "proofrail_dispatcher_dev_pw"
    )
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,128}", password):
        raise ValueError(
            "DISPATCHER_DATABASE_PASSWORD must be a 20-128 character "
            "alphanumeric test credential."
        )
    for db in ["proofrail", "proofrail_test"]:
        conn = await asyncpg.connect(f"postgresql://postgres:postgres@localhost:5432/{db}")
        exists = await conn.fetchval(
            "SELECT 1 FROM pg_roles WHERE rolname = 'proofrail_dispatcher'"
        )
        if not exists:
            await conn.execute(
                "CREATE ROLE proofrail_dispatcher WITH "
                "LOGIN "
                "NOSUPERUSER "
                "NOCREATEDB "
                "NOCREATEROLE "
                "NOINHERIT "
                "NOREPLICATION "
                "NOBYPASSRLS "
                f"PASSWORD '{password}';"
            )
            print(f"Created proofrail_dispatcher in {db}")
        else:
            print(f"proofrail_dispatcher already exists in {db}")
        # The role may have been created by migrations with a different bootstrap
        # password. Keep the dedicated CI/dev credential deterministic.
        await conn.execute(
            f"ALTER ROLE proofrail_dispatcher WITH LOGIN PASSWORD '{password}';"
        )
        await conn.execute(f"GRANT CONNECT ON DATABASE {db} TO proofrail_dispatcher;")
        await conn.close()


if __name__ == "__main__":
    asyncio.run(main())
