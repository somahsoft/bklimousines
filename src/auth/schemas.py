from pydantic import BaseModel, EmailStr, Field


class AccessTokensResponse(BaseModel):
    access_token: str
    type: str


class Credentials(BaseModel):
    email: EmailStr
    password: str = Field(max_length=50)


class UserBase(BaseModel):
    first_name: str = Field(min_length=2, max_length=50)
    last_name: str = Field(min_length=2, max_length=50)
    email: EmailStr
    phone: str = Field(min_length=8, max_length=50)


class UserRead(UserBase):
    slug: str = Field(min_length=20, max_length=255)


class UserWrite(UserBase):
    password: str = Field(min_length=8, max_length=50)
