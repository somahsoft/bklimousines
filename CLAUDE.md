# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

**Package manager:** `uv` (not pip)

```bash
# Install dependencies
uv sync

# Run development server
uv run fastapi dev src/main.py

# Run all tests
uv run pytest tests/

# Run a single test file
uv run pytest tests/test_auth.py

# Run a single test by name
uv run pytest tests/test_auth.py::test_function_name

# Database migrations
uv run alembic upgrade head
uv run alembic revision --autogenerate -m "description"
```

## Infrastructure

**Databases (Docker):**
- Dev DB: PostgreSQL on port `5433` (container: `lusolimousine_db`)
- Test DB: PostgreSQL on port `5434` (container: `lusolimousine_db_test`)
- Adminer UI: port `8080`

```bash
docker compose up -d
```

**Required `.env` variables:**
- `DATABASE_URL`, `TEST_DATABASE_URL`
- `SECRET_KEY` — JWT signing key (AuthX)
- `PASSWORD_RESET_KEY` — 32-byte hex key for JWE encryption (password reset tokens)
- `BASE_HOST_URL`, `PASSWORD_RESET_CONFIRM_URL`, `PASSWORD_RESET_EXPIRATION_IN_MINUTES`
- `RESEND_MAIL_SERVER_KEY` — Resend SMTP API key

## Architecture

FastAPI app (`src/main.py`) with a single router module so far: `src/auth/`.

**Request flow:**
1. `src/main.py` — app entrypoint, mounts routers, creates tables
2. `src/database.py` — SQLAlchemy engine/session from `DATABASE_URL`
3. `src/dependencies.py` — `get_database()` session dependency
4. `src/auth/libs.py` — AuthX instance (JWT config)
5. `src/auth/dependencies.py` — `access_token_no_blacklisted_required` (checks `BlacklistedToken` table), `get_current_user`
6. `src/auth/router.py` — all `/users/*` endpoints

**Auth endpoints** (`/users` prefix):
- `POST /login` — returns access token + sets refresh cookie
- `POST /signup`
- `POST /logout` — blacklists the JTI
- `POST /refresh` — uses refresh cookie, returns new access token
- `GET /me`
- `POST /password-reset-request` — sends JWE-encrypted token via Resend email
- `POST /password-reset-confirm/`

**JWT strategy:** AuthX library with access token in headers, refresh token in cookies. Logout invalidates tokens via `BlacklistedToken` table (JTI stored in DB). Password reset uses JWE (`python-jose`) with a separate symmetric key.

**Testing:** `tests/conftest.py` creates/drops DB tables per test using `TEST_DATABASE_URL`. Fixtures: `db_session`, `client`, `authenticated_client`, `invalid_user_client`. FastAPI dependency overrides are used to inject the test DB session and mock auth.
