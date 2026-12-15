
from fastapi import FastAPI, HTTPException, status, Request
from pydantic import BaseModel, Field
from contextlib import asynccontextmanager
from pathlib import Path
from db import init_db
from helper import encript_message, reveal_secret
from fastapi.responses import FileResponse
import os

STATIC_DIR = Path(__file__).parent / "static"

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield

app = FastAPI(lifespan=lifespan)

class SecretCreate(BaseModel):
    message: str = Field(..., min_length=1, max_length=10_000)
    ttl_seconds: int = Field(default=3600, ge=60, le=86400)

class SecretReveal(BaseModel):
    key: str = Field(..., min_length=1)

@app.post("/get_secret_message/{secret_id}/reveal")
def get_message(secret_id: str,payload:SecretReveal ):
    plaintext = reveal_secret(secret_id, payload.key)
    if plaintext is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Secret not found, expired, or invalid key",
        )
    return {"message": plaintext}


@app.get("/")
def home_page():
    return FileResponse(STATIC_DIR / "index.html")

@app.get("/s/{secret_id}")
def view_secret_page(secret_id: str):
    # Safe against preview bots: does NOT touch SQLite
    return FileResponse(STATIC_DIR / "reveal.html")

@app.post("/secret_message", status_code=status.HTTP_201_CREATED)
def put_secret_message(payload: SecretCreate, request: Request):
    #encription algo to encript message
    base_url = os.getenv("BASE_URL") or str(request.base_url).rstrip("/")
    secret_id, url = encript_message(payload.message, base_url, payload.ttl_seconds)

    return {
        "secret_id": secret_id,
        "url": url,
        "expires_in": payload.ttl_seconds,
    }