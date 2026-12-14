from sqlalchemy.engine import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.orm import declarative_base
from typing import Any
from .config import app_settings

engine = create_engine(
    url=app_settings.database_url,
    echo=app_settings.debug,
)

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

Base: Any = declarative_base()
