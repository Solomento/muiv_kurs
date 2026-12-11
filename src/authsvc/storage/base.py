"""Storage declarative base model.

Single responsibility: provide the shared SQLAlchemy declarative base for all storage models.
"""

from __future__ import annotations

from sqlalchemy.orm import DeclarativeBase

__all__ = ["Base"]


class Base(DeclarativeBase):
    """Declarative base class for all SQLAlchemy ORM models in authsvc storage."""
