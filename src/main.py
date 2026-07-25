from fastapi import FastAPI

app = FastAPI()


@app.get(path="/")
def main():
    return "hello world"





