from fastapi import Depends

from authx import TokenPayload

from authx.exceptions import RevokedTokenError

from ..dependencies import get_database

from sqlalchemy.orm import Session

from fastapi.security import OAuth2PasswordBearer

from .models import User, BlacklistedToken

from .libs import authx

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/users/login")


def get_current_user(token: str = Depends(oauth2_scheme)) -> User | None:
    pass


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
