from pydantic_settings import BaseSettings, SettingsConfigDict
from fastapi_mail import FastMail, ConnectionConfig
from pydantic import SecretStr
from pathlib import Path


class AppSettings(BaseSettings):
    database_url: str
    test_database_url: str
    secret_key: SecretStr
    password_reset_key: SecretStr
    base_host_url: str
    password_reset_confirm_url: str
    password_reset_expiration_in_minutes: int
    resend_mail_server_key: SecretStr
    debug: bool = False

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


app_settings = AppSettings()

# Email configuration
conf = ConnectionConfig(
    MAIL_USERNAME="resend",
    MAIL_PASSWORD=app_settings.resend_mail_server_key,
    MAIL_FROM="contact@lusolimousines.ch",
    MAIL_PORT=587,
    MAIL_SERVER="smtp.resend.com",
    MAIL_FROM_NAME="Antonio Francisco",
    TEMPLATE_FOLDER=Path(__file__).parent.parent / "templates",
    MAIL_STARTTLS=True,
    MAIL_SSL_TLS=False,
    USE_CREDENTIALS=True,
    VALIDATE_CERTS=True,
)

fast_mail = FastMail(config=conf)
