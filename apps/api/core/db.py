from __future__ import annotations

import importlib.util
from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator, Optional

from sqlalchemy import create_engine
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool

from core.config import get_settings


class Base(DeclarativeBase):
    pass


def _has_module(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


class SyncToAsyncSessionAdapter:
    """Thin async-compatible facade over a real SQLAlchemy 2.0 Session for local fallback without aiosqlite."""

    def __init__(self, sync_session: Session) -> None:
        self._session = sync_session

    def add(self, instance: Any) -> None:
        self._session.add(instance)

    def add_all(self, instances: Any) -> None:
        self._session.add_all(instances)

    async def execute(self, statement: Any, params: Any = None, **kwargs: Any) -> Any:
        if params is not None:
            return self._session.execute(statement, params, **kwargs)
        return self._session.execute(statement, **kwargs)

    async def scalar(self, statement: Any, params: Any = None, **kwargs: Any) -> Any:
        if params is not None:
            return self._session.scalar(statement, params, **kwargs)
        return self._session.scalar(statement, **kwargs)

    async def scalars(self, statement: Any, params: Any = None, **kwargs: Any) -> Any:
        if params is not None:
            return self._session.scalars(statement, params, **kwargs)
        return self._session.scalars(statement, **kwargs)

    async def get(self, entity: Any, ident: Any, **kwargs: Any) -> Any:
        return self._session.get(entity, ident, **kwargs)

    async def delete(self, instance: Any) -> None:
        self._session.delete(instance)

    async def flush(self, objects: Any = None) -> None:
        self._session.flush(objects)

    async def commit(self) -> None:
        self._session.commit()

    async def rollback(self) -> None:
        self._session.rollback()

    async def refresh(self, instance: Any, attribute_names: Any = None) -> None:
        self._session.refresh(instance, attribute_names=attribute_names)

    async def close(self) -> None:
        self._session.close()

    async def __aenter__(self) -> "SyncToAsyncSessionAdapter":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            self._session.rollback()
        self._session.close()


class DatabaseManager:
    """Manages SQLAlchemy async engine (Postgres/aiosqlite) with automatic SQLite sync fallback."""

    def __init__(self, database_url: Optional[str] = None) -> None:
        self.database_url = database_url or get_settings().database_url
        self.is_native_async = False
        self.async_engine: Optional[AsyncEngine] = None
        self.sync_engine = None
        self._async_session_factory = None
        self._sync_session_factory = None
        self._init_engine(self.database_url)

    def _init_engine(self, url: str) -> None:
        if url.startswith("postgresql+asyncpg://") and _has_module("asyncpg"):
            self.async_engine = create_async_engine(url, echo=False, pool_pre_ping=True)
            self._async_session_factory = async_sessionmaker(
                self.async_engine, class_=AsyncSession, expire_on_commit=False
            )
            self.is_native_async = True
            return

        if url.startswith("sqlite+aiosqlite://") and _has_module("aiosqlite"):
            connect_args = {"check_same_thread": False}
            kwargs: dict[str, Any] = {"connect_args": connect_args}
            if ":memory:" in url:
                kwargs["poolclass"] = StaticPool
            self.async_engine = create_async_engine(url, echo=False, **kwargs)
            self._async_session_factory = async_sessionmaker(
                self.async_engine, class_=AsyncSession, expire_on_commit=False
            )
            self.is_native_async = True
            return

        # Local fallback (e.g., Python 3.15 without aiosqlite/asyncpg installed)
        sync_url = url.replace("sqlite+aiosqlite://", "sqlite://")
        if sync_url.startswith("postgresql+asyncpg://"):
            sync_url = "sqlite:///:memory:"
        connect_args = {"check_same_thread": False} if sync_url.startswith("sqlite://") else {}
        kwargs = {"connect_args": connect_args}
        if sync_url.startswith("sqlite://") and (":memory:" in sync_url or sync_url == "sqlite://"):
            kwargs["poolclass"] = StaticPool
        self.sync_engine = create_engine(sync_url, echo=False, **kwargs)
        self._sync_session_factory = sessionmaker(
            bind=self.sync_engine, autocommit=False, autoflush=False, expire_on_commit=False
        )
        self.is_native_async = False

    def configure(self, database_url: str) -> None:
        """Reconfigure engine (primarily for tests)."""
        self.database_url = database_url
        self.async_engine = None
        self.sync_engine = None
        self._async_session_factory = None
        self._sync_session_factory = None
        self._init_engine(database_url)

    async def init_models(self) -> None:
        if self.is_native_async and self.async_engine is not None:
            async with self.async_engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
        elif self.sync_engine is not None:
            Base.metadata.create_all(bind=self.sync_engine)

    async def drop_models(self) -> None:
        if self.is_native_async and self.async_engine is not None:
            async with self.async_engine.begin() as conn:
                await conn.run_sync(Base.metadata.drop_all)
        elif self.sync_engine is not None:
            Base.metadata.drop_all(bind=self.sync_engine)

    async def dispose(self) -> None:
        if self.async_engine is not None:
            await self.async_engine.dispose()
        if self.sync_engine is not None:
            self.sync_engine.dispose()

    @asynccontextmanager
    async def session(self) -> AsyncGenerator[Any, None]:
        if self.is_native_async and self._async_session_factory is not None:
            async with self._async_session_factory() as s:
                yield s
        elif self._sync_session_factory is not None:
            s = SyncToAsyncSessionAdapter(self._sync_session_factory())
            async with s:
                yield s
        else:
            raise RuntimeError("DatabaseManager not initialized")


db_manager = DatabaseManager()


async def get_db() -> AsyncGenerator[Any, None]:
    async with db_manager.session() as session:
        yield session
