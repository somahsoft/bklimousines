from fastapi import Depends, HTTPException, status

from authx import TokenPayload

from authx.exceptions import RevokedTokenError

from ..dependencies import get_database

from sqlalchemy.orm import Session

from fastapi.security import OAuth2PasswordBearer

from .models import User, BlacklistedToken

from .libs import authx

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/users/login")


def access_token_no_blacklisted_required(
    payload: TokenPayload = Depends(authx.access_token_required),
    session: Session = Depends(get_database),
):

    jti = payload.jti

    blacklisted = (
        session.query(BlacklistedToken).filter(BlacklistedToken.jti == jti).first()
    )

    if blacklisted:

        raise RevokedTokenError("Token has been revoked")

    return payload


def get_current_user(
    payload: TokenPayload = Depends(access_token_no_blacklisted_required),
    session: Session = Depends(get_database),
) -> User | None:

    user: User | None = session.query(User).filter(User.slug == payload.sub).first()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="User Does not exist"
        )

    return user
