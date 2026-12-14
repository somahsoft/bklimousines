from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    status,
    Response,
    Request,
    BackgroundTasks,
)
from fastapi.responses import JSONResponse
from fastapi_mail import MessageSchema, MessageType
from sqlalchemy.orm import Session
from ..config import fast_mail

from fastapi.security import OAuth2PasswordRequestForm

from .schemas import (
    UserRead,
    UserWrite,
    AccessTokensResponse,
    PasswordResetRequest,
    PasswordResetConfirm,
)


from .models import User, BlacklistedToken

from .dependencies import (
    access_token_no_blacklisted_required,
    get_current_user,
)

from fastapi_mail import NameEmail


from ..dependencies import get_database


from authx import AuthX, AuthXConfig, TokenResponse, TokenPayload


from ..config import app_settings


from .libs import authx


from jose import jwe
from jose.exceptions import JWEError

import json

from datetime import datetime, timedelta, timezone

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

    if not user_db or not user_db.verify_password(oauth_form.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password"
        )

    if not user_db.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Account is not active"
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
        first_name=str(user_db.first_name),
        last_name=str(user_db.last_name),
        email=str(user_db.email),
        phone=str(user_db.phone),
        slug=str(user_db.slug),
    )


@auth_router.post("/logout")
def logout(
    response: Response,
    payload: TokenPayload = Depends(access_token_no_blacklisted_required),
    session: Session = Depends(get_database),
):

    token = BlacklistedToken(jti=payload.jti, token_type=payload.type)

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
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(e)
        )

    acess_token = authx.create_access_token(uid=payload.sub)

    return AccessTokensResponse(access_token=acess_token, type="bearer")


@auth_router.get("/me")
def get_me(user: User = Depends(get_current_user)):

    return UserRead(
        first_name=str(user.first_name),
        last_name=str(user.last_name),
        email=str(user.email),
        phone=str(user.phone),
        slug=str(user.slug),
    )


@auth_router.post("/password-reset-request")
def password_reset_request(
    password_reset_request: PasswordResetRequest,
    background_tasks: BackgroundTasks,
    session: Session = Depends(get_database),
):

    user: User | None = (
        session.query(User).filter(User.email == password_reset_request.email).first()
    )

    if not user:
        return {"detail": "If that email address is registered, a password reset link has been sent."}

    expiration_time = (
        datetime.now(timezone.utc)
        + timedelta(minutes=app_settings.password_reset_expiration_in_minutes)
    ).timestamp()
    
    data = {"sub": str(user.slug), "exp": expiration_time}

    token = jwe.encrypt(
        plaintext=json.dumps(data),
        key=bytes.fromhex(app_settings.password_reset_key.get_secret_value()),
        algorithm="dir",
        encryption="A256GCM",
    ).decode("utf-8")

    reset_url = f"{app_settings.base_host_url}{app_settings.password_reset_confirm_url}?token={token}"

    body = {
        "brand_name": "Lusolimousine SA",
        "first_name": user.display_name,
        "reset_url": reset_url,
        "expiration_minutes": app_settings.password_reset_expiration_in_minutes,
        "year": 2026,
    }

    message = MessageSchema(
        subject="Password Reset Request",
        recipients=[NameEmail(name=user.display_name, email=str(user.email))],
        template_body=body,
        subtype=MessageType.html,
    )

    background_tasks.add_task(
        fast_mail.send_message, message, template_name="forgotten_password_email.html"
    )

    return {"detail": "If that email address is registered, a password reset link has been sent."}


@auth_router.post("/password-reset-confirm/")
def password_reset_confirm(
    token: str,
    password_reset_confirm: PasswordResetConfirm,
    session: Session = Depends(get_database),
):

    if password_reset_confirm.password != password_reset_confirm.password_repeat:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Both passwords don't match, repeate again",
        )

    try:
        claim = jwe.decrypt(
            jwe_str=token, key=bytes.fromhex(app_settings.password_reset_key.get_secret_value())
        )
    except JWEError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired token. Retry again with new token",
        )

    data = json.loads(claim)
    expiration_time = datetime.fromtimestamp(data["exp"], tz=timezone.utc)
    if expiration_time <= datetime.now(timezone.utc):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired token. Retry again with new token",
        )

    user: User | None = session.query(User).filter(User.slug == data["sub"]).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No user found with the token",
        )

    user.set_hash_password(password=password_reset_confirm.password)
    session.add(user)
    session.commit()

    content = {"detail": "password has been successfuly changed", "success": True}
    return JSONResponse(content=content, status_code=status.HTTP_200_OK)
