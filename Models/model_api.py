"""
model_api.py  -  the Phishing Net model as a small web service

The Node backend sends one email here and gets back the model's answer.
The model files are loaded once when the service starts, so each check is quick.

Endpoints
    GET  /health    is the service up and the model loaded?
    POST /predict   check one email

POST /predict, request body (JSON):
    {
      "subject":     "Balance Due Immediately",          (text, can be empty)
      "body":        "Your student account has ...",      (text, can be empty)
      "body_html":   "",                                  (optional)
      "links":       ["https://mysail.oakland.edu"],      (optional, links typed in the Links box)
      "attachments": ["invoice.pdf"]                      (optional, file names only)
    }
The sender is not used on purpose: the phishing we care about comes from real,
hacked oakland.edu accounts, so the sender address tells us nothing.

Response (JSON):
    {
      "verdict":       "safe" | "suspicious" | "phishing",
      "risk_score":    0-100 (the text model's score),
      "reasons":       ["...", "..."],
      "model_version": "modelC-embed+rules-v1"
    }

Run locally (from this folder):   uvicorn model_api:app --port 8000
"""
import logging
from contextlib import asynccontextmanager
from typing import List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from phishing_detector import PhishingDetector

MAX_TEXT = 100_000      # characters; longer emails are cut (the model only reads the start anyway)
MAX_LINKS = 50
MAX_ATTACHMENTS = 20

log = logging.getLogger("model_api")
detector = None


@asynccontextmanager
async def lifespan(app):
    global detector
    print("Loading model files...", flush=True)
    detector = PhishingDetector()
    print("Model ready", flush=True)
    yield


app = FastAPI(title="Phishing Net model", lifespan=lifespan)


class Email(BaseModel):
    subject: str = ""
    body: str = ""
    body_html: str = ""
    links: List[str] = Field(default_factory=list, max_length=MAX_LINKS)
    attachments: List[str] = Field(default_factory=list, max_length=MAX_ATTACHMENTS)


class Result(BaseModel):
    verdict: str
    risk_score: int
    reasons: List[str]
    model_version: str


@app.get("/health")
def health():
    return {"status": "ok" if detector is not None else "loading"}


@app.post("/predict", response_model=Result)
def predict(email: Email):
    if not (email.subject.strip() or email.body.strip()):
        raise HTTPException(status_code=400, detail="Subject or body is needed.")
    try:
        result = detector.predict(
            email.subject[:MAX_TEXT],
            email.body[:MAX_TEXT],
            email.body_html[:MAX_TEXT],
            links=[link[:2048] for link in email.links],
            attachments=[name[:255] for name in email.attachments],
        )
    except Exception:
        log.exception("Model failed on this email")
        raise HTTPException(status_code=500, detail="The model could not check this email.")
    return result
