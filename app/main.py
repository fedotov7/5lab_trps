import re
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from . import models, schemas
from .predict_api import router as predict_router
from .database import Base, engine, get_db, SessionLocal
from .metrics import (
    FINDINGS_DETECTED, HTTP_LATENCY, HTTP_REQUESTS, RULES_REJECTED, SCANS_EXECUTED, render_metrics,
)

Base.metadata.create_all(bind=engine)

DEFAULT_RULES = [
    ("SQL Injection", r"(execute|query)\s*\(.*(\+|%|f['\"]).*", "high", "CWE-89",
     "Конкатенация строки в SQL-запросе"),
    ("XSS", r"innerHTML\s*=|document\.write\(", "high", "CWE-79",
     "Небезопасная вставка HTML"),
    ("Eval usage", r"\beval\s*\(", "critical", "CWE-95",
     "Использование eval"),
    ("Hardcoded password", r"(password|passwd|secret)\s*=\s*['\"].+['\"]", "medium", "CWE-798",
     "Пароль в исходном коде"),
]


@asynccontextmanager
async def lifespan(app: FastAPI):
    db = SessionLocal()
    if db.query(models.Rule).count() == 0:
        for n, p, s, c, d in DEFAULT_RULES:
            db.add(models.Rule(name=n, pattern=p, severity=s, cwe=c, description=d))
        db.commit()
    db.close()
    yield


app = FastAPI(title="SAST Analyzer API", lifespan=lifespan)


@app.middleware("http")
async def collect_metrics(request: Request, call_next):
    start = time.perf_counter()
    status = 500
    try:
        response = await call_next(request)
        status = response.status_code
        return response
    finally:
        route = request.scope.get("route")
        path = route.path if route is not None else "unmatched"
        if path != "/metrics":
            HTTP_REQUESTS.labels(request.method, path, str(status)).inc()
            HTTP_LATENCY.labels(request.method, path).observe(time.perf_counter() - start)


# ---------- System ----------
app.include_router(predict_router)


@app.get("/health", tags=["system"])
def health(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        return JSONResponse(status_code=503, content={"status": "error", "db": "unavailable"})
    return {"status": "ok", "db": "up"}


@app.get("/metrics", tags=["system"])
def metrics(db: Session = Depends(get_db)):
    body, content_type = render_metrics(db)
    return Response(content=body, media_type=content_type)


# ---------- Projects ----------
@app.post("/projects/", response_model=schemas.ProjectOut, status_code=201)
def create_project(project: schemas.ProjectCreate, db: Session = Depends(get_db)):
    if db.query(models.Project).filter_by(name=project.name).first():
        raise HTTPException(409, "Project already exists")
    db_project = models.Project(**project.model_dump())
    db.add(db_project)
    db.commit()
    db.refresh(db_project)
    return db_project


@app.get("/projects/", response_model=list[schemas.ProjectOut])
def list_projects(db: Session = Depends(get_db)):
    return db.query(models.Project).all()


@app.get("/projects/{project_id}", response_model=schemas.ProjectOut)
def get_project(project_id: int, db: Session = Depends(get_db)):
    project = db.get(models.Project, project_id)
    if not project:
        raise HTTPException(404, "Project not found")
    return project


@app.put("/projects/{project_id}", response_model=schemas.ProjectOut)
def update_project(project_id: int, data: schemas.ProjectCreate, db: Session = Depends(get_db)):
    project = db.get(models.Project, project_id)
    if not project:
        raise HTTPException(404, "Project not found")
    for k, v in data.model_dump().items():
        setattr(project, k, v)
    db.commit()
    db.refresh(project)
    return project


@app.delete("/projects/{project_id}", status_code=204)
def delete_project(project_id: int, db: Session = Depends(get_db)):
    project = db.get(models.Project, project_id)
    if not project:
        raise HTTPException(404, "Project not found")
    db.delete(project)
    db.commit()


# ---------- Rules ----------
@app.post("/rules/", response_model=schemas.RuleOut, status_code=201)
def create_rule(rule: schemas.RuleCreate, db: Session = Depends(get_db)):
    try:
        re.compile(rule.pattern)
    except re.error:
        RULES_REJECTED.inc()
        raise HTTPException(422, "Invalid regex pattern")
    if db.query(models.Rule).filter_by(name=rule.name).first():
        raise HTTPException(409, "Rule already exists")
    db_rule = models.Rule(**rule.model_dump())
    db.add(db_rule)
    db.commit()
    db.refresh(db_rule)
    return db_rule


@app.get("/rules/", response_model=list[schemas.RuleOut])
def list_rules(db: Session = Depends(get_db)):
    return db.query(models.Rule).all()


@app.delete("/rules/{rule_id}", status_code=204)
def delete_rule(rule_id: int, db: Session = Depends(get_db)):
    rule = db.get(models.Rule, rule_id)
    if not rule:
        raise HTTPException(404, "Rule not found")
    db.delete(rule)
    db.commit()


# ---------- Scans ----------
@app.post("/projects/{project_id}/scans", response_model=schemas.ScanOut, status_code=201)
def run_scan(project_id: int, req: schemas.ScanRequest, db: Session = Depends(get_db)):
    if not db.get(models.Project, project_id):
        raise HTTPException(404, "Project not found")
    scan = models.Scan(project_id=project_id)
    db.add(scan)
    db.flush()
    rules = db.query(models.Rule).all()
    for lineno, line in enumerate(req.code.splitlines(), start=1):
        for rule in rules:
            if re.search(rule.pattern, line, re.IGNORECASE):
                db.add(models.Finding(scan_id=scan.id, rule_name=rule.name,
                                      severity=rule.severity, line=lineno,
                                      snippet=line.strip()))
                FINDINGS_DETECTED.labels(rule.severity).inc()
    db.commit()
    db.refresh(scan)
    SCANS_EXECUTED.inc()
    return scan


@app.get("/projects/{project_id}/scans", response_model=list[schemas.ScanOut])
def list_project_scans(project_id: int, db: Session = Depends(get_db)):
    if not db.get(models.Project, project_id):
        raise HTTPException(404, "Project not found")
    return (db.query(models.Scan)
            .filter_by(project_id=project_id)
            .order_by(models.Scan.id)
            .all())


@app.get("/scans/{scan_id}", response_model=schemas.ScanOut)
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(models.Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return scan
