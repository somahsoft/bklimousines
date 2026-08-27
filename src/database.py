from sqlalchemy.engine import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.orm import declarative_base
from typing import Any

engine = create_engine(
    "sqlite:///app.db",
    echo=True,
)

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

Base: Any = declarative_base()
