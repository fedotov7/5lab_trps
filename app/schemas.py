from datetime import datetime
from pydantic import BaseModel, ConfigDict


class ProjectCreate(BaseModel):
    name: str
    language: str = "python"
    description: str = ""


class ProjectOut(ProjectCreate):
    model_config = ConfigDict(from_attributes=True)
    id: int
    created_at: datetime


class RuleCreate(BaseModel):
    name: str
    pattern: str
    severity: str = "medium"
    cwe: str = ""
    description: str = ""


class RuleOut(RuleCreate):
    model_config = ConfigDict(from_attributes=True)
    id: int


class ScanRequest(BaseModel):
    code: str


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    rule_name: str
    severity: str
    line: int
    snippet: str


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    project_id: int
    status: str
    created_at: datetime
    findings: list[FindingOut] = []
