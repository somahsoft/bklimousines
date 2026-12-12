import pytest
import uuid
from authx import TokenPayload
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from src.database import Base
from src.config import app_settings
from src.main import app
from src.auth.models import User
from src.dependencies import get_database
from src.auth.dependencies import get_current_user, access_token_no_blacklisted_required

engine = create_engine(url=app_settings.test_database_url)

session_local = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def create_test_user(db_session):
    user = User(
        first_name="Abdiwali",
        last_name="Maxamed",
        email="testuser@example.com",
        phone="+41764833317",
        is_active=True,
    )
    user.set_hash_password(password="Maxamed@05121985")
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture(scope="function")
def db_session():
    """Create a fresh database for every test."""
    Base.metadata.create_all(bind=engine)
    session = session_local()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)


@pytest.fixture(scope="function")
def client(db_session):
    """Test database session"""

    def override_get_database():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_database] = override_get_database

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


@pytest.fixture(scope="function")
def authenticated_client(db_session):
    """Client with authentificated user"""
    test_user = create_test_user(db_session)

    def override_get_database():
        try:
            yield db_session
        finally:
            pass

    def override_get_current_user():
        return test_user

    app.dependency_overrides[get_database] = override_get_database
    app.dependency_overrides[get_current_user] = override_get_current_user

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


@pytest.fixture
def invalid_user_client(db_session):
    """
    Client with a valid token dependency but a user that does not exist.
    """

    def override_get_database():
        yield db_session

    def override_access_token_no_blacklisted_required():
        return TokenPayload(sub=str(uuid.uuid4()))

    app.dependency_overrides[get_database] = override_get_database

    app.dependency_overrides[access_token_no_blacklisted_required] = (
        override_access_token_no_blacklisted_required
    )

    with TestClient(app) as client:
        yield client

    app.dependency_overrides.clear()
