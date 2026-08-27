from fastapi import FastAPI
from .auth.router import auth_router
from .database import Base, engine

app = FastAPI()

# create database tables
Base.metadata.create_all(bind=engine)


app.include_router(router=auth_router)


@app.get(path="/")
def main():
    return "Welcome to lusolimousne private ride booking app"
