"""FastAPI backend for programmatic security audit access."""

from __future__ import annotations

from typing import Optional

from fastapi import BackgroundTasks, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from config import get_settings
from models.schemas import AuditRequest, InputType
from workflows.audit_graph import run_audit

settings = get_settings()
app = FastAPI(
    title=settings.app_name,
    description="AI-powered REST API security auditor with LangGraph agents",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory job store for async audits
_audit_jobs: dict[str, dict] = {}


class AuditResponse(BaseModel):
    scan_id: str
    status: str
    overall_score: Optional[float] = None
    findings_count: Optional[int] = None
    report_markdown: Optional[str] = None
    error: Optional[str] = None


@app.get("/health")
def health_check() -> dict:
    return {"status": "healthy", "app": settings.app_name}


@app.post("/audit", response_model=AuditResponse)
def start_audit(request: AuditRequest) -> AuditResponse:
    """Run a synchronous security audit (may take 1-3 minutes)."""
    report, state = run_audit(request)

    if state.get("error"):
        raise HTTPException(status_code=400, detail=state["error"])

    return AuditResponse(
        scan_id=state.get("scan_id", ""),
        status="completed",
        overall_score=report.overall_score if report else None,
        findings_count=len(report.findings) if report else 0,
        report_markdown=report.markdown_content if report else None,
    )


@app.post("/audit/async")
def start_audit_async(request: AuditRequest, background_tasks: BackgroundTasks) -> dict:
    """Queue an audit to run in the background."""
    import uuid

    job_id = str(uuid.uuid4())
    _audit_jobs[job_id] = {"status": "running", "progress": 0}

    def _run():
        def on_progress(update: dict):
            _audit_jobs[job_id].update({
                "status": "running",
                "progress": update.get("progress", 0),
                "stage": update.get("stage", ""),
            })

        report, state = run_audit(request, on_progress=on_progress)
        if state.get("error"):
            _audit_jobs[job_id] = {"status": "failed", "error": state["error"]}
        else:
            _audit_jobs[job_id] = {
                "status": "completed",
                "scan_id": state.get("scan_id"),
                "overall_score": report.overall_score if report else None,
                "findings_count": len(report.findings) if report else 0,
            }

    background_tasks.add_task(_run)
    return {"job_id": job_id, "status": "queued"}


@app.get("/audit/jobs/{job_id}")
def get_job_status(job_id: str) -> dict:
    if job_id not in _audit_jobs:
        raise HTTPException(status_code=404, detail="Job not found")
    return _audit_jobs[job_id]
