"""
Pydantic schemas for Sentinel AI.

All data that flows between agents is validated against these models.
The AnalyzerAgent and RemediationAgent use the JSON schemas derived from
these models as tool input schemas, guaranteeing structured output from Claude.
"""
import uuid
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class VulnerabilityType(str, Enum):
    SQL_INJECTION = "sql_injection"
    COMMAND_INJECTION = "command_injection"
    PATH_TRAVERSAL = "path_traversal"
    XSS = "xss"
    HARDCODED_CREDENTIALS = "hardcoded_credentials"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    SSRF = "ssrf"
    XXE = "xxe"
    BROKEN_AUTH = "broken_auth"
    SENSITIVE_DATA_EXPOSURE = "sensitive_data_exposure"
    IDOR = "idor"
    OPEN_REDIRECT = "open_redirect"
    OTHER = "other"


class CodeLocation(BaseModel):
    file_path: str
    line_start: int
    line_end: int
    column_start: Optional[int] = None
    column_end: Optional[int] = None


class Vulnerability(BaseModel):
    id: str = Field(default_factory=lambda: f"VULN-{uuid.uuid4().hex[:8].upper()}")
    type: VulnerabilityType
    severity: Severity
    title: str
    description: str
    location: CodeLocation
    vulnerable_code: str
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None
    references: list[str] = Field(default_factory=list)


class ExploitResult(BaseModel):
    vulnerability_id: str
    exploit_code: str
    exploit_language: str = "python"
    exploit_explanation: str
    is_confirmed: bool
    sandbox_output: Optional[str] = None
    impact: str


class RemediationFix(BaseModel):
    vulnerability_id: str
    file_path: str
    line_start: int
    line_end: int
    original_code: str
    fixed_code: str
    explanation: str
    diff: Optional[str] = None


class CodebaseContext(BaseModel):
    root_path: str
    total_files: int
    language_breakdown: dict[str, int]
    files: list[dict[str, Any]]
    dependency_files: list[dict[str, str]]


class AuditReport(BaseModel):
    audit_id: str = Field(default_factory=lambda: f"AUDIT-{uuid.uuid4().hex[:8].upper()}")
    target_path: str
    total_files_scanned: int
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    exploits: list[ExploitResult] = Field(default_factory=list)
    fixes: list[RemediationFix] = Field(default_factory=list)
    summary: str = ""
    risk_score: float = 0.0
    pr_url: Optional[str] = None
    duration_seconds: float = 0.0
