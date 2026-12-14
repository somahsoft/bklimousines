import json
import uuid
import jwt
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch
from fastapi import status
from authx import TokenPayload
from jose import jwe
from src.config import app_settings
from src.auth.models import User, BlacklistedToken
from src.auth.libs import authx
from src.main import app
from src.auth.schemas import UserWrite
from src.auth.dependencies import access_token_no_blacklisted_required
from tests.conftest import create_test_user

# Endpoint for get user information


def test_get_user_me(authenticated_client):
    response = authenticated_client.get("/users/me")
    assert response.status_code == status.HTTP_200_OK

    data = response.json()
    assert data["first_name"] == "Abdiwali"
    assert data["email"] == "testuser@example.com"


def test_get_user_me_no_user(client):
    response = client.get("/users/me")
    assert response.status_code == status.HTTP_401_UNAUTHORIZED

    data = response.json()
    assert "Error" in data["message"]
    assert data["error_type"] == "MissingTokenError"


def test_get_user_me_invalid_user(invalid_user_client):
    response = invalid_user_client.get("/users/me")
    assert response.status_code == status.HTTP_404_NOT_FOUND

    data = response.json()
    assert "User" in data["detail"]


# Endpoint for token refresh


def test_token_refresh(client):
    refresh_token = authx.create_refresh_token(uid="test-user-id")

    # Decode without verifying the signature.
    # We're only reading the CSRF claim.
    payload = jwt.decode(
        refresh_token,
        options={"verify_signature": False},
    )

    csrf_token = payload["csrf"]

    client.cookies.set(
        "refresh_token_cookie",
        refresh_token,
    )

    client.headers["X-CSRF-TOKEN"] = csrf_token

    response = client.post("/users/refresh")

    assert response.status_code == status.HTTP_200_OK

    data = response.json()

    assert "access_token" in data
    assert "refresh_token" in data
    assert data["type"] == "bearer"
    assert data["access_token"]


def test_token_refresh_missing_cookie(client):
    response = client.post("/users/refresh")
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT

    data = response.json()
    assert "Missing cookie" in data["detail"]


def test_token_refresh_with_body_token(client):
    refresh_token = authx.create_refresh_token(uid="test-user-id")

    response = client.post(
        "/users/refresh",
        json={"refresh_token": refresh_token},
    )

    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["type"] == "bearer"


def test_refresh_with_access_token(client):
    access_token = authx.create_access_token(uid="test-user-id")

    client.cookies.set(
        "refresh_token_cookie",
        access_token,
    )

    csrf_token = str(uuid.uuid4())

    client.cookies.set(
        "crf_token_cookie",
        csrf_token,
    )

    client.headers["X-CSRF-TOKEN"] = csrf_token

    response = client.post("/users/refresh")

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT

    data = response.json()
    assert "'refresh' token required" in data["detail"]


#  Endpoint for logout user
def test_user_logout_with_no_token(client):
    response = client.post("/users/logout")
    assert response.status_code == status.HTTP_401_UNAUTHORIZED

    data = response.json()
    assert data["message"] == "Token Error"
    assert data["error_type"] == "MissingTokenError"


def test_user_logout_with_expired_token(client):
    expired_token = authx.create_access_token(
        uid="test-user-id", expiry=timedelta(minutes=-30)
    )

    client.headers["Authorization"] = f"Bearer {expired_token}"

    response = client.post("/users/logout")
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT

    data = response.json()
    assert data["message"] == "Token has expired"
    assert data["error_type"] == "TokenExpiredError"


def test_user_logout_with_blacklisted_token(client, db_session):
    access_token = authx.create_access_token(uid="test-user-id")

    payload = jwt.decode(
        access_token,
        options={"verify_signature": False},
    )

    blacklisted_token = BlacklistedToken(
        jti=payload["jti"],
        token_type=payload["type"],
    )

    db_session.add(blacklisted_token)
    db_session.commit()

    client.headers["Authorization"] = f"Bearer {access_token}"

    response = client.post("/users/logout")
    assert response.status_code == status.HTTP_401_UNAUTHORIZED

    data = response.json()
    assert data["message"] == "Invalid token"
    assert data["error_type"] == "RevokedTokenError"


def test_user_logout(client, db_session):
    access_token = authx.create_access_token(uid="test-user-id")
    refresh_token = authx.create_refresh_token(uid="test-user-id")

    client.headers["Authorization"] = f"Bearer {access_token}"
    client.cookies.set("refresh_token_cookie", refresh_token)

    response = client.post("/users/logout")

    assert response.status_code == status.HTTP_200_OK
    assert response.cookies.get("refresh_token_cookie") == None

    data = response.json()
    assert data["detail"] == "User successfully disconnected"

    blacklisted_token = db_session.query(BlacklistedToken).filter(
        BlacklistedToken.jti == "test-user-id"
    )
    assert blacklisted_token


def test_user_logout_blacklists_refresh_token(client, db_session):
    access_token = authx.create_access_token(uid="test-user-id")
    refresh_token = authx.create_refresh_token(uid="test-user-id")

    refresh_payload = jwt.decode(refresh_token, options={"verify_signature": False})

    client.headers["Authorization"] = f"Bearer {access_token}"

    response = client.post(
        "/users/logout",
        json={"refresh_token": refresh_token},
    )

    assert response.status_code == status.HTTP_200_OK

    blacklisted = db_session.query(BlacklistedToken).filter(
        BlacklistedToken.jti == refresh_payload["jti"]
    ).first()
    assert blacklisted is not None
    assert blacklisted.token_type == "refresh"


def test_user_signup_empty_body(client):
    response = client.post(url="/users/signup", json={})
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT

    errors = response.json()["detail"]

    for field_name, field_info in UserWrite.model_fields.items():
        # Only test fields that don't have a default value
        if field_info.is_required():
            assert any(
                error["loc"] == ["body", field_name]
                and error["msg"] == "Field required"
                for error in errors
            )


def test_user_signup_minium_length_first_name(client):
    user = {
        "first_name": "d",
        "last_name": "test",
        "email": "test@example.com",
        "phone": "+410764833317",
        "password": "ValidPass@1",
    }
    response = client.post("/users/signup", json=user)
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT

    error = response.json()["detail"][0]
    assert error["loc"] == ["body", "first_name"]
    assert "2 characters" in error["msg"]
    assert error["type"] == "string_too_short"


def test_user_signup_max_length_first_name(client):
    first_name_too_long = "d" * 51
    user = {
        "first_name": first_name_too_long,
        "last_name": "test",
        "email": "test@example.com",
        "phone": "+410764833317",
        "password": "ValidPass@1",
    }
    response = client.post("/users/signup", json=user)
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT

    error = response.json()["detail"][0]
    assert error["loc"] == ["body", "first_name"]
    assert "50 characters" in error["msg"]
    assert error["type"] == "string_too_long"


def test_user_signup_minium_length_last_name(client):
    user = {
        "first_name": "test",
        "last_name": "t",
        "email": "test@example.com",
        "phone": "+410764833317",
        "password": "ValidPass@1",
    }
    response = client.post("/users/signup", json=user)
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT

    error = response.json()["detail"][0]
    assert error["loc"] == ["body", "last_name"]
    assert "2 characters" in error["msg"]
    assert error["type"] == "string_too_short"


def test_user_signup_max_length_last_name(client):
    last_name_too_long = "d" * 51
    user = {
        "first_name": "test",
        "last_name": last_name_too_long,
        "email": "test@example.com",
        "phone": "+410764833317",
        "password": "ValidPass@1",
    }
    response = client.post("/users/signup", json=user)
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT

    error = response.json()["detail"][0]
    assert error["loc"] == ["body", "last_name"]
    assert "50 characters" in error["msg"]
    assert error["type"] == "string_too_long"


def test_user_signup_invalid_atsign_email(client):
    invalid_email = "test.example.com"
    user = {
        "first_name": "test",
        "last_name": "example",
        "email": invalid_email,
        "phone": "+410764833317",
        "password": "ValidPass@1",
    }
    response = client.post("/users/signup", json=user)
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT

    error = response.json()["detail"][0]
    assert error["loc"] == ["body", "email"]
    assert "must have an @-sign" in error["msg"]
    assert error["type"] == "value_error"


def test_user_signup_invalid_domain_email(client):
    invalid_email = "test@example."
    user = {
        "first_name": "test",
        "last_name": "example",
        "email": invalid_email,
        "phone": "+410764833317",
        "password": "ValidPass@1",
    }
    response = client.post("/users/signup", json=user)
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT

    error = response.json()["detail"][0]
    assert error["loc"] == ["body", "email"]
    assert "not a valid email" in error["msg"]
    assert error["type"] == "value_error"


def test_user_signup_minimum_length_phone(client):
    invalid_phone = "123"
    user = {
        "first_name": "test",
        "last_name": "example",
        "email": "test@example.com",
        "phone": invalid_phone,
        "password": "ValidPass@1",
    }
    response = client.post("/users/signup", json=user)
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT

    error = response.json()["detail"][0]
    assert error["loc"] == ["body", "phone"]
    assert "7 characters" in error["msg"]
    assert error["type"] == "string_too_short"


def test_user_signup_max_length_phone(client):
    invalid_phone = "1" * 51
    user = {
        "first_name": "test",
        "last_name": "example",
        "email": "test@example.com",
        "phone": invalid_phone,
        "password": "ValidPass@1",
    }
    response = client.post("/users/signup", json=user)
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT

    error = response.json()["detail"][0]
    assert error["loc"] == ["body", "phone"]
    assert "14 characters" in error["msg"]
    assert error["type"] == "string_too_long"


def test_user_password_reset_confirm_no_token(client):
    response = client.post("/users/password-reset-confirm/")
    error = response.json()["detail"][0]

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert error["loc"] == ["query", "token"]
    assert error["type"] == "missing"


def test_user_password_reset_confirm_invalid_token(client):
    token = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..oTz1Bl9ahQOnuQaa.IWcnfs4SX6TcB6le2P_OROg7nPsQPrYMsq.8_MWuqnuXhXKyTP9frh7IA"
    response = client.post(
        url=f"/users/password-reset-confirm/?token={token}",
        json={"password": "ValidPass@1", "password_repeat": "ValidPass@1"},
    )

    assert response.status_code == status.HTTP_400_BAD_REQUEST
    assert "Invalid or expired token" in response.json()["detail"]


# Login endpoint tests


def test_user_login_success(client, db_session):
    create_test_user(db_session)
    response = client.post(
        "/users/login",
        data={"username": "testuser@example.com", "password": "Maxamed@05121985"},
    )
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["type"] == "bearer"


def test_user_login_wrong_password(client, db_session):
    create_test_user(db_session)
    response = client.post(
        "/users/login",
        data={"username": "testuser@example.com", "password": "WrongPass@1"},
    )
    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert "Invalid" in response.json()["detail"]


def test_user_login_nonexistent_user(client):
    response = client.post(
        "/users/login",
        data={"username": "nobody@example.com", "password": "SomePass@1"},
    )
    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert "Invalid" in response.json()["detail"]


def test_user_login_inactive_user(client, db_session):
    user = User(
        first_name="Inactive",
        last_name="User",
        email="inactive@example.com",
        phone="+41764833318",
        is_active=False,
    )
    user.set_hash_password("ValidPass@1")
    db_session.add(user)
    db_session.commit()

    response = client.post(
        "/users/login",
        data={"username": "inactive@example.com", "password": "ValidPass@1"},
    )
    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert "not active" in response.json()["detail"]


# Signup duplicate constraint tests


def test_user_signup_success(client):
    user = {
        "first_name": "Test",
        "last_name": "User",
        "email": "newuser@example.com",
        "phone": "+41764833319",
        "password": "ValidPass@1",
    }
    response = client.post("/users/signup", json=user)
    assert response.status_code == status.HTTP_200_OK

    data = response.json()
    assert data["first_name"] == "Test"
    assert data["email"] == "newuser@example.com"
    assert "slug" in data


def test_user_signup_success(client):
    user = {
        "first_name": "Test",
        "last_name": "User",
        "email": "newuser@example.com",
        "phone": "+41764833319",
        "password": "ValidPass@1",
    }
    response = client.post("/users/signup", json=user)
    assert response.status_code == status.HTTP_200_OK

    data = response.json()
    assert data["first_name"] == "Test"
    assert data["email"] == "newuser@example.com"
    assert "slug" in data


def test_user_signup_duplicate_email(client, db_session):
    create_test_user(db_session)
    user = {
        "first_name": "Test",
        "last_name": "User",
        "email": "testuser@example.com",
        "phone": "+41764833318",
        "password": "ValidPass@1",
    }
    response = client.post("/users/signup", json=user)
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert "Email" in response.json()["detail"]


def test_user_signup_duplicate_phone(client, db_session):
    create_test_user(db_session)
    user = {
        "first_name": "Test",
        "last_name": "User",
        "email": "other@example.com",
        "phone": "+41764833317",
        "password": "ValidPass@1",
    }
    response = client.post("/users/signup", json=user)
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert "Phone" in response.json()["detail"]


# Password complexity validation tests


def test_user_signup_password_no_uppercase(client):
    user = {
        "first_name": "Test",
        "last_name": "User",
        "email": "test@example.com",
        "phone": "+41764833317",
        "password": "nouppercas3@",
    }
    response = client.post("/users/signup", json=user)
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    error = response.json()["detail"][0]
    assert error["loc"] == ["body", "password"]
    assert "uppercase" in error["msg"]


def test_user_signup_password_no_digit(client):
    user = {
        "first_name": "Test",
        "last_name": "User",
        "email": "test@example.com",
        "phone": "+41764833317",
        "password": "NoDigitPass@",
    }
    response = client.post("/users/signup", json=user)
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    error = response.json()["detail"][0]
    assert error["loc"] == ["body", "password"]
    assert "digit" in error["msg"]


def test_user_signup_password_no_special_char(client):
    user = {
        "first_name": "Test",
        "last_name": "User",
        "email": "test@example.com",
        "phone": "+41764833317",
        "password": "NoSpecial123",
    }
    response = client.post("/users/signup", json=user)
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    error = response.json()["detail"][0]
    assert error["loc"] == ["body", "password"]
    assert "special" in error["msg"]


# --- Password reset helpers & tests ---


def make_reset_token(sub: str, offset_minutes: int = 30) -> str:
    exp = (datetime.now(timezone.utc) + timedelta(minutes=offset_minutes)).timestamp()
    return jwe.encrypt(
        plaintext=json.dumps({"sub": sub, "exp": exp}),
        key=bytes.fromhex(app_settings.password_reset_key.get_secret_value()),
        algorithm="dir",
        encryption="A256GCM",
    ).decode("utf-8")


def test_password_reset_request_unknown_email(client):
    response = client.post(
        "/users/password-reset-request",
        json={"email": "nobody@example.com"},
    )
    assert response.status_code == status.HTTP_200_OK
    assert "If that email address is registered" in response.json()["detail"]


@patch("src.auth.router.fast_mail.send_message", new_callable=AsyncMock)
def test_password_reset_request_known_email(mock_send, client, db_session):
    create_test_user(db_session)
    response = client.post(
        "/users/password-reset-request",
        json={"email": "testuser@example.com"},
    )
    assert response.status_code == status.HTTP_200_OK
    assert "If that email address is registered" in response.json()["detail"]
    mock_send.assert_called_once()


def test_password_reset_confirm_passwords_mismatch(client, db_session):
    user = create_test_user(db_session)
    token = make_reset_token(str(user.slug))
    response = client.post(
        "/users/password-reset-confirm/",
        params={"token": token},
        json={"password": "ValidPass@1", "password_repeat": "Different@1"},
    )
    assert response.status_code == status.HTTP_400_BAD_REQUEST
    assert "don't match" in response.json()["detail"]


def test_password_reset_confirm_expired_token(client):
    token = make_reset_token(str(uuid.uuid4()), offset_minutes=-1)
    response = client.post(
        "/users/password-reset-confirm/",
        params={"token": token},
        json={"password": "ValidPass@1", "password_repeat": "ValidPass@1"},
    )
    assert response.status_code == status.HTTP_400_BAD_REQUEST
    assert "Invalid or expired token" in response.json()["detail"]


def test_password_reset_confirm_user_not_found(client):
    token = make_reset_token(str(uuid.uuid4()))
    response = client.post(
        "/users/password-reset-confirm/",
        params={"token": token},
        json={"password": "ValidPass@1", "password_repeat": "ValidPass@1"},
    )
    print(response.json())
    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert "No user found" in response.json()["detail"]


def test_password_reset_confirm_success(client, db_session):
    user = create_test_user(db_session)
    token = make_reset_token(str(user.slug))
    new_password = "NewPass@99"
    response = client.post(
        "/users/password-reset-confirm/",
        params={"token": token},
        json={"password": new_password, "password_repeat": new_password},
    )
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert data["success"] is True
    assert "successfuly changed" in data["detail"]

    db_session.refresh(user)
    assert user.verify_password(new_password)
