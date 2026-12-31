from __future__ import annotations

from logging.config import fileConfig
from typing import cast

from alembic import context
from sqlalchemy import engine_from_config, pool

from tacticfoundry.core.config import settings
from tacticfoundry.db.base import Base

# Import all models so they register on Base.metadata
from tacticfoundry.db import models  # noqa: F401

# this is the Alembic Config object, which provides
# access to the values within the .ini file in use.
config = context.config

# Interpret the config file for Python logging.
# This line sets up loggers basically.
if config.config_file_name is not None:
    fileConfig(cast(str, config.config_file_name))

# Add your model's MetaData object here
# for 'autogenerate' support
target_metadata = Base.metadata

# Override the sqlalchemy.url from our environment-based settings
config.set_main_option("sqlalchemy.url", settings.database_url)


def _build_include_object():
    """Build an include_object filter for Alembic autogenerate.

    When the -x include_tables=... option is provided (e.g.,
    -x include_tables=correlation_rules,correlation_results), only the
    named tables are compared. All other tables, along with their
    columns, indexes, constraints, and foreign keys, are excluded from
    the metadata comparison. This prevents unrelated schema drift in
    other modules from failing Module G's verification step.

    When no include_tables option is given, all objects are included
    (default Alembic behavior).
    """

    include_tables_arg = context.get_x_argument(
        as_dictionary=True
    ).get("include_tables")

    include_tables = None
    if include_tables_arg:
        include_tables = {
            table.strip()
            for table in include_tables_arg.split(",")
            if table.strip()
        }

    def include_object(object, name, type_, reflected, compare_to):
        if type_ == "table" and include_tables is not None:
            return name in include_tables
        return True

    return include_object


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode.

    This configures the context with just a URL
    and not an Engine, though an Engine is acceptable
    here as well.  By skipping the Engine creation
    we don't even need a DBAPI to be available.

    Calls to context.execute() here emit the given string to the
    script output.
    """
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        include_object=_build_include_object(),
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode.

    In this scenario we need to create an Engine
    and associate a connection with the context.
    """
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            include_object=_build_include_object(),
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
