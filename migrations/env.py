"""Alembic environment configuration for PROOFRAIL multi-schema migrations."""

import os
import sys
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

# Add src to Python path for model discovery
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from proofrail.core.config import get_settings
from proofrail.infrastructure.database.models import Base

# this is the Alembic Config object, which provides
# access to the values within the .ini file in use.
config = context.config

# Interpret the config file for Python logging.
# This line sets up loggers basically.
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# target metadata for 'autogenerate' support
target_metadata = Base.metadata

# Architecture-mandated multi-schema list
PROOFRAIL_SCHEMAS = [
    "identity",
    "policy",
    "execution",
    "approval",
    "verification",
    "recovery",
    "evidence",
]


def get_url() -> str:
    """Retrieve migration database connection URL (connects as proofrail_migrator role)."""
    settings = get_settings()
    try:
        x_args = dict(context.get_x_argument(as_dictionary=True))
    except Exception:
        x_args = {}

    x_section = config.get_section("alembic:x") or {}
    for k, v in x_section.items():
        if k not in x_args:
            x_args[k] = v

    base_url = settings.migration_database_url
    if "db_name" in x_args and x_args["db_name"]:
        base_prefix = base_url.rsplit("/", 1)[0]
        return f"{base_prefix}/{x_args['db_name']}"
    if x_args.get("test_db") == "true":
        # Replace only the trailing database name path component
        if base_url.endswith("/proofrail"):
            return base_url[:-10] + "/proofrail_test"
    return base_url


def include_object(object_, name, type_, _reflected, _compare_to):
    """Determine whether a schema or table should be included in migrations."""
    if type_ == "schema":
        return name in PROOFRAIL_SCHEMAS
    if type_ == "table":
        schema = getattr(object_, "schema", None)
        return schema in PROOFRAIL_SCHEMAS or schema is None
    return True


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode.

    Generates raw SQL statements without requiring a live database connection.
    """
    url = get_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        include_schemas=True,
        include_object=include_object,
        version_table_schema="public",
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode with a live database connection."""
    configuration = config.get_section(config.config_ini_section) or {}
    configuration["sqlalchemy.url"] = get_url()

    connectable = engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            include_schemas=True,
            include_object=include_object,
            version_table_schema="public",
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
