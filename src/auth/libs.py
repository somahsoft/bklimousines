from authx import AuthX, AuthXConfig
from ..config import app_settings

config = AuthXConfig(
    JWT_SECRET_KEY=app_settings.secret_key,
    JWT_TOKEN_LOCATION=["headers", "cookies"],
)

authx: AuthX = AuthX(config=config)
