"""Database engine and sessions."""

from __future__ import annotations

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from .models import Base


# Create the engine for a database URL and make sure the tables exist. An
# in-memory SQLite URL (used by the tests) gets one shared connection, and
# SQLite is told to enforce foreign keys (PostgreSQL always does), so
# deleting a watch deletes its matches on both. A SQLite file uses WAL mode
# and waits up to 30 seconds for a lock, so the result writer, the stats
# recorder and report queries run at the same time without "database is
# locked" errors; synchronous=FULL flushes every commit to disk, so a
# power cut cannot lose results whose log positions were already saved.
def make_engine(url: str) -> Engine:
    if url.startswith("sqlite"):
        memory = ":memory:" in url
        pool = {"poolclass": StaticPool} if memory else {}
        engine = create_engine(url, connect_args={"check_same_thread": False, "timeout": 30}, **pool)

        @event.listens_for(engine, "connect")
        def _fk_on(dbapi_conn, _record):
            dbapi_conn.execute("PRAGMA foreign_keys=ON")
            if not memory:
                dbapi_conn.execute("PRAGMA journal_mode=WAL")
                dbapi_conn.execute("PRAGMA synchronous=FULL")
    else:
        engine = create_engine(url, pool_pre_ping=True)
    Base.metadata.create_all(engine)
    return engine


# A session factory bound to an engine.
def make_sessionmaker(engine: Engine) -> sessionmaker:
    return sessionmaker(engine, expire_on_commit=False)
