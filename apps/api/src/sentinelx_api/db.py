"""Database engine, declarative base, session factory, and health helpers.

Tenant Isolation & Connection Pooling Design (pre-RLS foundation):
- Pooled connections are shared across requests and tenants. Never issue
  session-scoped ``SET app.current_tenant_id`` statements on pooled connections.
- When PostgreSQL RLS is enabled in a later milestone, tenant context must be
  bound per transaction via ``SET LOCAL app.current_tenant_id = '<uuid>'``
  inside an explicit transaction using a dedicated ``NOBYPASSRLS`` application
  role (distinct from the migration owner role).
- Authentication and membership discovery execute before a tenant is chosen and
  must remain strictly scoped to the authenticated principal.
"""

import logging
import uuid
from collections.abc import Generator
from datetime import UTC, datetime

from sqlalchemy import Engine, MetaData, create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from sentinelx_api.config import Settings

logger = logging.getLogger(__name__)

NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """Shared declarative base for all SentinelX SQLAlchemy models."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


def utcnow() -> datetime:
    """Return current timezone-aware UTC timestamp."""
    return datetime.now(UTC)


def build_engine(settings: Settings) -> Engine:
    """Create a SQLAlchemy engine from typed settings."""
    connect_args: dict[str, object] = {}
    db_url = settings.resolved_database_url()
    if db_url.startswith("postgresql"):
        connect_args["connect_timeout"] = settings.db_connect_timeout_seconds
    return create_engine(
        db_url,
        pool_pre_ping=settings.db_pool_pre_ping,
        connect_args=connect_args,
    )


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a configured SQLAlchemy session factory."""
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def check_database_health(engine: Engine) -> bool:
    """Return True if the database responds to a simple readiness probe."""
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return True
    except SQLAlchemyError as exc:
        logger.warning("Database health check failed (%s)", type(exc).__name__)
        return False


def bind_tenant_db_context(
    session: Session,
    *,
    tenant_id: uuid.UUID,
    user_id: uuid.UUID,
) -> None:
    """Bind transaction-scoped tenant and user GUCs on PostgreSQL."""
    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        session.execute(
            text(
                "SELECT set_config('app.current_tenant_id', :tenant_id, true), "
                "set_config('app.current_user_id', :user_id, true)"
            ),
            {"tenant_id": str(tenant_id), "user_id": str(user_id)},
        )


def bind_user_db_context(session: Session, *, user_id: uuid.UUID) -> None:
    """Bind transaction-scoped user GUC and clear tenant GUC on PostgreSQL."""
    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        session.execute(
            text(
                "SELECT set_config('app.current_tenant_id', '', true), "
                "set_config('app.current_user_id', :user_id, true)"
            ),
            {"user_id": str(user_id)},
        )


def session_scope(
    session_factory: sessionmaker[Session],
) -> Generator[Session, None, None]:
    """Yield a database session, roll back on error, and ensure it closes after use."""
    session = session_factory()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
