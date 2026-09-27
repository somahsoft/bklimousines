from pydantic import BaseModel, EmailStr, Field


class AccessTokensResponse(BaseModel):
    access_token: str
    type: str


class Credentials(BaseModel):
    email: EmailStr
    password: str = Field(max_length=50)


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    password: str = Field(min_length=8, max_length=255)
    password_repeat: str = Field(min_length=8, max_length=255)


class UserBase(BaseModel):
    first_name: str = Field(min_length=2, max_length=50)
    last_name: str = Field(min_length=2, max_length=50)
    email: EmailStr
    phone: str = Field(min_length=7, max_length=14, pattern=r"^\+[1-9]\d{7,14}$")


class UserRead(UserBase):
    slug: str = Field(min_length=20, max_length=255)


class UserWrite(UserBase):
    password: str = Field(min_length=8, max_length=50)
