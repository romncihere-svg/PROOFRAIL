"""Provision proofrail_dispatcher role in PostgreSQL for dev/testing."""

import asyncio
import asyncpg


async def main() -> None:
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
                "PASSWORD 'proofrail_dispatcher_dev_pw';"
            )
            print(f"Created proofrail_dispatcher in {db}")
        else:
            print(f"proofrail_dispatcher already exists in {db}")
        # The role may have been created by migrations with a different bootstrap
        # password. Keep the dedicated CI/dev credential deterministic.
        await conn.execute(
            "ALTER ROLE proofrail_dispatcher WITH LOGIN PASSWORD 'proofrail_dispatcher_dev_pw';"
        )
        await conn.execute(f"GRANT CONNECT ON DATABASE {db} TO proofrail_dispatcher;")
        await conn.close()


if __name__ == "__main__":
    asyncio.run(main())
