from pydantic import BaseModel, EmailStr, Field, field_validator
import re


def _validate_password_complexity(value: str) -> str:
    if not re.search(r'[A-Z]', value):
        raise ValueError("Password must contain at least one uppercase letter")
    if not re.search(r'\d', value):
        raise ValueError("Password must contain at least one digit")
    if not re.search(r'[!@#$%^&*()\-_=+\[\]{};:\'",.<>?/\\|`~]', value):
        raise ValueError("Password must contain at least one special character")
    return value


class AccessTokensResponse(BaseModel):
    access_token: str
    refresh_token: str
    type: str


class RefreshTokenRequest(BaseModel):
    refresh_token: str | None = None


class LogoutRequest(BaseModel):
    refresh_token: str | None = None


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    password: str = Field(min_length=8, max_length=255)
    password_repeat: str = Field(min_length=8, max_length=255)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return _validate_password_complexity(value)


class UserBase(BaseModel):
    first_name: str = Field(min_length=2, max_length=50)
    last_name: str = Field(min_length=2, max_length=50)
    email: EmailStr
    phone: str = Field(min_length=7, max_length=14, pattern=r"^\+[1-9]\d{7,14}$")


class UserRead(UserBase):
    slug: str = Field(min_length=20, max_length=255)


class UserWrite(UserBase):
    password: str = Field(min_length=8, max_length=50)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return _validate_password_complexity(value)
