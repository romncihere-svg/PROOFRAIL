"""Provision proofrail_dispatcher role in PostgreSQL for dev/testing."""

import asyncio
import os

import asyncpg


async def main() -> None:
    admin_password = os.environ.get("POSTGRES_ADMIN_PASSWORD")
    dispatcher_password = os.environ.get("DISPATCHER_DATABASE_PASSWORD")
    if not dispatcher_password:
        raise RuntimeError(
            "DISPATCHER_DATABASE_PASSWORD is required; refusing a default dispatcher credential."
        )
    if not admin_password:
        raise RuntimeError(
            "POSTGRES_ADMIN_PASSWORD is required; refusing passwordless PostgreSQL admin access."
        )
    for db in ["proofrail", "proofrail_test"]:
        conn = await asyncpg.connect(
            host=os.environ.get("DATABASE_HOST", "localhost"),
            port=int(os.environ.get("DATABASE_PORT", "5432")),
            user=os.environ.get("POSTGRES_ADMIN_USER", "postgres"),
            password=admin_password,
            database=db,
        )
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
                "PASSWORD 'temporary-unusable-password';"
            )
            print(f"Created proofrail_dispatcher in {db}")
        else:
            print(f"proofrail_dispatcher already exists in {db}")
        password_sql = await conn.fetchval(
            "SELECT format('ALTER ROLE %I PASSWORD %L', 'proofrail_dispatcher', $1)",
            dispatcher_password,
        )
        await conn.execute(password_sql)
        await conn.execute(f"GRANT CONNECT ON DATABASE {db} TO proofrail_dispatcher;")
        await conn.close()


if __name__ == "__main__":
    asyncio.run(main())
