"""A FastAPI service that scans what comes in before it does anything with it.

    uvicorn fastapi_app:app --port 9000
    curl -X POST localhost:9000/feedback -H "Content-Type: application/json" \\
         -d '{"text": "Mail me at anna@example.com"}'
"""

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from aegivorn import AegivornError, AsyncAegivornClient, ContentBlockedError
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """One client for the whole service, so that connections are reused."""
    async with AsyncAegivornClient(
        os.environ["AEGIVORN_API_KEY"], os.environ["AEGIVORN_URL"]
    ) as client:
        app.state.aegivorn = client
        yield


app = FastAPI(lifespan=lifespan)


@app.exception_handler(ContentBlockedError)
async def blocked(_request: Request, _error: ContentBlockedError) -> JSONResponse:
    # Without the reason: it would help an attacker to find a way around.
    return JSONResponse({"detail": "This text cannot be processed."}, status_code=422)


@app.exception_handler(AegivornError)
async def not_inspected(_request: Request, _error: AegivornError) -> JSONResponse:
    """No inspection means no processing."""
    return JSONResponse({"detail": "Temporarily unavailable."}, status_code=503)


class Feedback(BaseModel):
    text: str = Field(max_length=10_000)


@app.post("/feedback")
async def feedback(body: Feedback, request: Request) -> dict[str, str]:
    client: AsyncAegivornClient = request.app.state.aegivorn
    text = (await client.scan_input(body.text)).text_or_raise(body.text)
    # From here on only the scanned text is used: store it, or give it to a model.
    return {"accepted": text}
