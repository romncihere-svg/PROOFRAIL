"""Script to cleanly initialize and reset PROOFRAIL PostgreSQL databases and Redis."""

from pathlib import Path

import psycopg
import redis

ROOT_DIR = Path(__file__).resolve().parent.parent
INIT_SQL_PATH = ROOT_DIR / "docker" / "postgres" / "init-db.sql"


def reset_redis() -> None:
    print("[1/4] Resetting Redis to clean state...")
    r = redis.Redis(host="localhost", port=6379, db=0, protocol=2)
    r.flushall()
    print("      Redis flushall completed.")


def clean_database_init() -> None:
    print("[2/4] Initializing clean PostgreSQL databases...")
    admin_conn_str = "postgresql://postgres:postgres@localhost:5432/postgres"

    with open(INIT_SQL_PATH, encoding="utf-8") as f:
        init_sql = f.read()

    with psycopg.connect(admin_conn_str, autocommit=True) as conn:
        with conn.cursor() as cur:
            # Terminate connections to proofrail and proofrail_test
            for dbname in ("proofrail", "proofrail_test"):
                cur.execute(
                    """
                    SELECT pg_terminate_backend(pid)
                    FROM pg_stat_activity
                    WHERE datname = %s AND pid <> pg_backend_pid();
                    """,
                    (dbname,),
                )
                cur.execute(f"DROP DATABASE IF EXISTS {dbname};")
                cur.execute(f"CREATE DATABASE {dbname};")
                print(f"      Re-created database {dbname}.")

    # Execute init-db.sql for both databases
    for dbname in ("proofrail", "proofrail_test"):
        db_conn_str = f"postgresql://postgres:postgres@localhost:5432/{dbname}"
        with psycopg.connect(db_conn_str, autocommit=True) as conn:
            with conn.cursor() as cur:
                # Replace database name references if any in sql
                sql_to_run = init_sql.replace("proofrail", dbname)
                # Note: role names proofrail_* must remain the same
                sql_to_run = sql_to_run.replace(f"{dbname}_migrator", "proofrail_migrator")
                sql_to_run = sql_to_run.replace(f"{dbname}_app", "proofrail_app")
                sql_to_run = sql_to_run.replace(f"{dbname}_auth", "proofrail_auth")
                sql_to_run = sql_to_run.replace(
                    f"{dbname}_identity_fn_owner", "proofrail_identity_fn_owner"
                )
                sql_to_run = sql_to_run.replace(f"{dbname}_admin", "proofrail_admin")
                cur.execute(sql_to_run)
                print(f"      Executed init-db.sql on {dbname}.")

    print("Clean database initialization completed successfully.")


if __name__ == "__main__":
    reset_redis()
    clean_database_init()
