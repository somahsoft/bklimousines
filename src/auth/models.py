from sqlalchemy import Column, String, Integer, Boolean, DateTime, Text

from sqlalchemy.orm import Session

from sqlalchemy.dialects.postgresql import UUID

from src.database import Base

from typing import Any

from datetime import datetime, timezone

import bcrypt
import uuid


class User(Base):

    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)

    first_name = Column(String(50), nullable=False)

    last_name = Column(String(50), nullable=False)

    email = Column(String(50), nullable=False, unique=True, index=True)

    password_hash = Column(String(255), nullable=False)

    phone = Column(String(50), nullable=False, index=True)

    slug = Column(
        UUID(as_uuid=True), default=lambda: uuid.uuid4(), index=True, unique=True
    )

    is_active = Column(Boolean, default=False)

    is_superuser = Column(Boolean, default=False)

    last_login = Column(DateTime, nullable=True)

    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    update_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    def __repr__(self):

        return f"<User(id={self.id}, name='{self.display_name}', email='{self.email}')>"

    def set_hash_password(self, password: str) -> None:
        """Hash and set the user's password."""

        salt = bcrypt.gensalt()

        hashed = bcrypt.hashpw(password.encode("utf-8"), salt)

        setattr(self, "password_hash", hashed.decode("utf-8"))

    def verify_password(self, password: str) -> bool:
        """Verify the provided password against the stored hash."""

        return bcrypt.checkpw(
            password.encode("utf-8"), self.password_hash.encode("utf-8")
        )

    def update_last_login(self, session: Session) -> None:
        """Update the last login timestamp."""

        self.last_login = datetime.now(timezone.utc)
        session.commit()

    @property
    def is_verified(self) -> bool:
        """Return True if the user is active and authenticated."""

        return bool(self.is_active)

    @property
    def display_name(self) -> str:
        """Return the user's display name (full name or username)."""

        return f"{self.first_name.capitalize()} {self.last_name.capitalize()}"


class BlacklistedToken(Base):

    __tablename__ = "blacklisted_tokens"

    id = Column(Integer, primary_key=True, autoincrement=True)
    jti = Column(String(70), nullable=False, unique=True, index=True)
    token_type = Column(String(50), default="access")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
