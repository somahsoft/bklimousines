from fastapi import APIRouter, Depends, HTTPException, status, Response, Request
from sqlalchemy.orm import Session
from fastapi.security import OAuth2PasswordRequestForm
from .schemas import UserRead, UserWrite, Credentials, AccessTokensResponse
from .models import User, BlacklistedToken
from .dependencies import oauth2_scheme
from ..dependencies import get_database
from authx import AuthX, AuthXConfig, TokenResponse, TokenPayload
from ..config import app_settings

config = AuthXConfig(
    JWT_SECRET_KEY=app_settings.secret_key,
    JWT_TOKEN_LOCATION=["headers", "cookies"],
)

authx: AuthX = AuthX(config=config)

# All endpoint related to authentification a
auth_router = APIRouter(prefix="/users")


@auth_router.post(path="/login")
def login(
    response: Response,
    oauth_form: OAuth2PasswordRequestForm = Depends(),
    session: Session = Depends(get_database),
) -> AccessTokensResponse:

    # get user form the database

    user_db: User | None = (
        session.query(User).filter(User.email == oauth_form.username).first()
    )

    if not user_db:

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="User not found"
        )

    # check password against stored hash

    if not user_db.verify_password(oauth_form.password):

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password"
        )

    # Generate token for authentificated user

    token_pair: TokenResponse = authx.create_token_pair(uid=str(user_db.slug))
    authx.set_refresh_cookies(token=token_pair.refresh_token, response=response)

    user_db.update_last_login(session=session)

    return AccessTokensResponse(
        access_token=token_pair.access_token, type=token_pair.token_type
    )


@auth_router.post("/signup")
def signup(user: UserWrite, session: Session = Depends(get_database)) -> UserRead:

    user_db = User(**user.model_dump(exclude={"password"}))

    # Check if user email already exists

    existing_user_email = session.query(User).filter(User.email == user.email).first()

    if existing_user_email:

        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Email already registered",
        )

    # check if phone number already exists

    existing_user_phone = session.query(User).filter(User.phone == user.phone).first()

    if existing_user_phone:

        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Phone number arleady registered",
        )

    # Hash the password before saving

    user_db.set_hash_password(user.password)

    # Saving the object in database

    session.add(user_db)
    session.commit()

    session.refresh(user_db)

    return UserRead(
        first_name=user_db.first_name,
        last_name=user_db.last_name,
        email=user_db.email,
        phone=user_db.phone,
        slug=user_db.slug,
    )


@auth_router.post("/logout")
def logout(
    response: Response,
    payload_token: TokenPayload = Depends(authx.access_token_required),
    session: Session = Depends(get_database),
):

    token_blacklisted = (
        session.query(BlacklistedToken)
        .filter(BlacklistedToken.jti == payload_token.jti)
        .first()
    )

    if token_blacklisted:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Token already blacklisted",
        )

    token = BlacklistedToken(jti=payload_token.jti, token_type=payload_token.type)

    session.add(token)
    session.commit()
    authx.unset_refresh_cookies(response=response)

    return {
        "detail": "User successfully disconnected",
    }


@auth_router.post("/refresh")
async def refresh(request: Request):
    try:
        refresh_token = await authx.get_refresh_token_from_request(
            request=request, locations=["cookies"]
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(e),
        )

    try:
        payload = authx.verify_token(
            token=refresh_token, verify_type=True, verify_csrf=True
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(e)
        )

    acess_token = authx.create_access_token(uid=payload.sub)

    return AccessTokensResponse(access_token=acess_token, type="bearer")


@auth_router.get("/me")
def get_me(
    payload: TokenPayload = Depends(authx.access_token_required),
    session: Session = Depends(get_database),
):
    user_db: User | None = session.query(User).filter(User.slug == payload.sub).first()

    return UserRead(
        first_name=str(user_db.first_name),
        last_name=str(user_db.last_name),
        email=str(user_db.email),
        phone=str(user_db.phone),
        slug=str(user_db.slug),
    )
