"""Unit tests for Pydantic schemas — no API calls required."""
import pytest

from sentinel.models.schemas import (
    AuditReport,
    CodeLocation,
    CodebaseContext,
    ExploitResult,
    RemediationFix,
    Severity,
    Vulnerability,
    VulnerabilityType,
)


def test_vulnerability_id_auto_generated():
    v = Vulnerability(
        type=VulnerabilityType.SQL_INJECTION,
        severity=Severity.HIGH,
        title="SQL Injection in login endpoint",
        description="User input interpolated directly into SQL query.",
        location=CodeLocation(file_path="app.py", line_start=24, line_end=26),
        vulnerable_code='query = f"SELECT * FROM users WHERE username = \'{username}\'"',
    )
    assert v.id.startswith("VULN-")
    assert len(v.id) == 13  # "VULN-" + 8 hex chars


def test_vulnerability_id_unique():
    make = lambda: Vulnerability(
        type=VulnerabilityType.XSS,
        severity=Severity.MEDIUM,
        title="XSS",
        description="XSS",
        location=CodeLocation(file_path="a.py", line_start=1, line_end=1),
        vulnerable_code="x",
    )
    ids = {make().id for _ in range(10)}
    assert len(ids) == 10


def test_audit_report_defaults():
    report = AuditReport(target_path="/tmp/repo", total_files_scanned=5)
    assert report.audit_id.startswith("AUDIT-")
    assert report.vulnerabilities == []
    assert report.exploits == []
    assert report.fixes == []
    assert report.risk_score == 0.0
    assert report.pr_url is None


def test_codebase_context():
    ctx = CodebaseContext(
        root_path="/tmp/test",
        total_files=3,
        language_breakdown={"python": 3},
        files=[],
        dependency_files=[],
    )
    assert ctx.total_files == 3
    assert ctx.language_breakdown["python"] == 3


def test_exploit_result_schema():
    er = ExploitResult(
        vulnerability_id="VULN-AABBCCDD",
        exploit_code="import os; print(os.getcwd())",
        exploit_explanation="Demonstrates path access.",
        is_confirmed=True,
        impact="Information disclosure",
    )
    assert er.is_confirmed is True
    assert er.exploit_language == "python"


def test_remediation_fix_schema():
    fix = RemediationFix(
        vulnerability_id="VULN-AABBCCDD",
        file_path="app.py",
        line_start=24,
        line_end=26,
        original_code='cursor.execute(f"SELECT * FROM users WHERE id = {uid}")',
        fixed_code='cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))',
        explanation="Use parameterised query to prevent SQL injection.",
    )
    assert fix.diff is None


def test_severity_enum_values():
    assert Severity.CRITICAL.value == "critical"
    assert Severity.HIGH.value == "high"
    assert Severity.MEDIUM.value == "medium"
    assert Severity.LOW.value == "low"
    assert Severity.INFO.value == "info"


def test_vulnerability_type_covers_owasp():
    types = {t.value for t in VulnerabilityType}
    assert "sql_injection" in types
    assert "command_injection" in types
    assert "xss" in types
    assert "path_traversal" in types
    assert "ssrf" in types
    assert "insecure_deserialization" in types
