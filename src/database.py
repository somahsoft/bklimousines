from sqlalchemy.engine import create_engine
from sqlalchemy.orm import sessionmaker

engine = create_engine(
    "sqlite:///app.db",
    echo=True,
)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False
)



