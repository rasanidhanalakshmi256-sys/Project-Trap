from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field
from dotenv import load_dotenv

from categories import ScanCategory
from analyzer import analyze
from database import get_history, initialize_database, save_scan
from llm_explanation import explain_with_llm

load_dotenv()


@asynccontextmanager
async def lifespan(_: FastAPI):
    initialize_database()
    yield


app = FastAPI(
    title="Project TRAP Scam Awareness API",
    description="Local rule-based scam indicator analysis and metadata-only scan history.",
    version="1.0.0",
    lifespan=lifespan,
)


class ScanRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    scan_type: ScanCategory
    text: str = Field(default="", max_length=20_000)
    sender: str = Field(default="", max_length=500)
    url: str = Field(default="", max_length=2_000)
    subject: str = Field(default="", max_length=500)
    include_llm: bool = False


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/scan")
def scan(request: ScanRequest) -> dict[str, object]:
    if not (request.text or request.sender or request.url or request.subject):
        raise HTTPException(
            status_code=422,
            detail="Provide message or email text, a subject, sender details, or a URL to analyze.",
        )
    result = analyze(
        request.scan_type,
        request.text,
        request.sender,
        request.url,
        request.subject,
    )
    if request.include_llm:
        llm_result = explain_with_llm(
            request.scan_type.value,
            "\n".join(part for part in (request.subject, request.text) if part),
            request.sender,
            request.url,
            result["indicators"],
        )
    else:
        llm_result = {"enabled": False, "explanation": None, "error": None}
    result["llm_enabled"] = llm_result["enabled"]
    result["llm_explanation"] = llm_result["explanation"]
    result["llm_error"] = llm_result["error"]
    result["scan_id"] = save_scan(result)
    return result


@app.get("/history")
def history(limit: int = Query(default=50, ge=1, le=200)) -> list[dict[str, object]]:
    return get_history(limit)
