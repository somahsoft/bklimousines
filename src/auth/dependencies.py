from fastapi import Depends
from fastapi.security import OAuth2PasswordBearer
from .models import User

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/users/login")


def get_current_user(token: str = Depends(oauth2_scheme)) -> User | None:
    pass
