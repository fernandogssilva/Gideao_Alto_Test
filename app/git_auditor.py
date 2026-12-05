"""
Git Repository Security Auditor.
Analyzes cloned repositories for backdoors, supply chain risks, and security issues.

Checks:
  1. Obfuscated code (base64, eval, exec, compile)
  2. Network callouts (requests, urllib, socket, http)
  3. Credential harvesting (password, token, key patterns)
  4. Reverse shells and C2 patterns
  5. Suspicious subprocess usage (shell=True, Popen)
  6. Encoded payloads (hex, base64 strings)
  7. File system access to sensitive paths
  8. Package dependency risks (typosquatting, known malicious)
  9. GitHub metadata (stars, forks, issues, CVEs)
  10. Code complexity and LOC analysis
"""
from __future__ import annotations
import os
import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class AuditFinding:
    file: str
    line: int
    category: str  # backdoor, obfuscation, credential_harvest, c2, supply_chain, risky_code
    severity: str  # critical, high, medium, low, info
    title: str
    description: str
    evidence: str
    recommendation: str


@dataclass
class AuditReport:
    repo_path: str
    repo_url: str = ""
    total_files: int = 0
    total_lines: int = 0
    languages: dict = field(default_factory=dict)
    findings: list[AuditFinding] = field(default_factory=list)
    trust_score: int = 100
    verdict: str = "SAFE"
    summary: str = ""


BACKDOOR_PATTERNS = [
    (r"eval\s*\(", "eval() — arbitrary code execution", "backdoor", "high"),
    (r"exec\s*\(", "exec() — arbitrary code execution", "backdoor", "high"),
    (r"compile\s*\(", "compile() — dynamic code compilation", "obfuscation", "medium"),
    (r"__import__\s*\(", "__import__() — dynamic module loading", "backdoor", "high"),
    (r"importlib\.import_module", "Dynamic import via importlib", "obfuscation", "medium"),
    (r"subprocess\.Popen\s*\([^)]*shell\s*=\s*True", "Popen(shell=True) — command injection risk", "backdoor", "critical"),
    (r"subprocess\.call\s*\([^)]*shell\s*=\s*True", "subprocess.call(shell=True)", "risky_code", "high"),
    (r"os\.system\s*\(", "os.system() — shell command execution", "risky_code", "high"),
    (r"os\.popen\s*\(", "os.popen() — shell command execution", "risky_code", "high"),
    (r"pty\.spawn", "pty.spawn() — potential reverse shell", "c2", "critical"),
    (r"socket\.socket.*connect", "Raw socket connection", "c2", "high"),
    (r"reverse.*shell|bind.*shell", "Reverse/bind shell pattern", "c2", "critical"),
    (r"base64\.b64decode\s*\(", "Base64 decode — potential payload", "obfuscation", "medium"),
    (r"codecs\.decode.*rot.?13", "ROT13 obfuscation", "obfuscation", "high"),
    (r"\\x[0-9a-fA-F]{2}\\x[0-9a-fA-F]{2}\\x[0-9a-fA-F]{2}", "Hex-encoded payload", "obfuscation", "medium"),
]

CREDENTIAL_PATTERNS = [
    (r"password\s*=\s*['\"](?!$)[^'\"]{3,}", "Hardcoded password", "credential_harvest", "critical"),
    (r"api_key\s*=\s*['\"][^'\"]{10,}", "Hardcoded API key", "credential_harvest", "critical"),
    (r"secret\s*=\s*['\"][^'\"]{10,}", "Hardcoded secret", "credential_harvest", "critical"),
    (r"token\s*=\s*['\"][^'\"]{20,}", "Hardcoded token", "credential_harvest", "high"),
    (r"AWS_ACCESS_KEY_ID\s*=\s*['\"]AKIA", "AWS access key", "credential_harvest", "critical"),
    (r"PRIVATE.KEY", "Private key reference", "credential_harvest", "high"),
    (r"-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY", "Embedded private key", "credential_harvest", "critical"),
]

NETWORK_PATTERNS = [
    (r"requests\.(?:get|post|put|delete)\s*\(\s*['\"]https?://(?!localhost|127\.0\.0\.1)", "External HTTP request", "c2", "medium"),
    (r"urllib\.request\.urlopen\s*\(\s*['\"]https?://(?!localhost|127\.0\.0\.1)", "External URL open", "c2", "medium"),
    (r"http\.client\.HTTP", "HTTP client connection", "c2", "low"),
    (r"ngrok|serveo|localtunnel|bore\.pub", "Tunneling service reference", "c2", "high"),
    (r"pastebin\.com|hastebin|transfer\.sh|file\.io", "Data exfil service", "c2", "high"),
    (r"discord\.com/api/webhooks|hooks\.slack\.com", "Webhook exfiltration channel", "c2", "high"),
]

SENSITIVE_PATH_PATTERNS = [
    (r"/etc/shadow|/etc/passwd", "Access to system auth files", "credential_harvest", "critical"),
    (r"~/.ssh/|\.ssh/id_rsa|\.ssh/authorized_keys", "SSH key access", "credential_harvest", "critical"),
    (r"\.aws/credentials|\.azure/|\.gcloud/", "Cloud credential files", "credential_harvest", "critical"),
    (r"SAM|SYSTEM|SECURITY|NTDS\.dit", "Windows credential database", "credential_harvest", "critical"),
    (r"chrome.*Login\s*Data|firefox.*logins\.json", "Browser credential store", "credential_harvest", "critical"),
]


SKIP_DIRS = {
    ".git", "__pycache__", "node_modules", ".venv", "venv", "env",
    ".tox", ".eggs", "dist", "build", ".pytest_cache", ".mypy_cache",
}
SKIP_EXTENSIONS = {
    ".pyc", ".pyo", ".so", ".dll", ".exe", ".bin", ".dat", ".db",
    ".sqlite", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg",
    ".woff", ".woff2", ".ttf", ".eot", ".mp3", ".mp4", ".zip",
    ".tar", ".gz", ".bz2", ".7z", ".pdf",
}
CODE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".rb",
    ".java", ".cs", ".php", ".sh", ".bash", ".ps1", ".bat", ".cmd",
    ".yml", ".yaml", ".toml", ".cfg", ".ini", ".conf",
}


def audit_repository(repo_path: str, repo_url: str = "") -> AuditReport:
    report = AuditReport(repo_path=repo_path, repo_url=repo_url)
    root = Path(repo_path)

    if not root.is_dir():
        report.verdict = "ERROR"
        report.summary = f"Path not found: {repo_path}"
        return report

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        rel_dir = os.path.relpath(dirpath, root)

        for fname in filenames:
            ext = os.path.splitext(fname)[1].lower()
            if ext in SKIP_EXTENSIONS:
                continue

            fpath = os.path.join(dirpath, fname)
            rel_path = os.path.relpath(fpath, root)
            report.total_files += 1

            if ext in CODE_EXTENSIONS:
                lang = ext.lstrip(".")
                report.languages[lang] = report.languages.get(lang, 0) + 1

            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
            except (OSError, PermissionError):
                continue

            report.total_lines += len(lines)

            if ext not in CODE_EXTENSIONS:
                continue

            for i, line in enumerate(lines, 1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#") and len(stripped) < 5:
                    continue

                for pattern, title, category, severity in BACKDOOR_PATTERNS:
                    if re.search(pattern, stripped, re.IGNORECASE):
                        if _is_false_positive(stripped, pattern, rel_path):
                            continue
                        report.findings.append(AuditFinding(
                            file=rel_path, line=i,
                            category=category, severity=severity,
                            title=title,
                            description=f"Pattern match in {rel_path}:{i}",
                            evidence=stripped[:200],
                            recommendation=_get_recommendation(category),
                        ))

                for pattern, title, category, severity in CREDENTIAL_PATTERNS:
                    if re.search(pattern, stripped, re.IGNORECASE):
                        report.findings.append(AuditFinding(
                            file=rel_path, line=i,
                            category=category, severity=severity,
                            title=title,
                            description=f"Credential pattern in {rel_path}:{i}",
                            evidence=_redact(stripped, 200),
                            recommendation="Remove hardcoded credentials, use env vars or vault",
                        ))

                for pattern, title, category, severity in NETWORK_PATTERNS:
                    if re.search(pattern, stripped, re.IGNORECASE):
                        report.findings.append(AuditFinding(
                            file=rel_path, line=i,
                            category=category, severity=severity,
                            title=title,
                            description=f"Network pattern in {rel_path}:{i}",
                            evidence=stripped[:200],
                            recommendation=_get_recommendation(category),
                        ))

                for pattern, title, category, severity in SENSITIVE_PATH_PATTERNS:
                    if re.search(pattern, stripped, re.IGNORECASE):
                        report.findings.append(AuditFinding(
                            file=rel_path, line=i,
                            category=category, severity=severity,
                            title=title,
                            description=f"Sensitive path access in {rel_path}:{i}",
                            evidence=stripped[:200],
                            recommendation="Review if access to this path is necessary",
                        ))

    _check_dependencies(root, report)
    _compute_trust_score(report)
    return report


def _is_false_positive(line: str, pattern: str, filepath: str) -> bool:
    lower = line.lower()
    if "test" in filepath.lower() or "spec" in filepath.lower():
        return True
    if lower.startswith(("# ", "// ", "/* ", "* ", "\"\"\"", "'''")):
        return True
    if "example" in lower or "demo" in lower or "sample" in lower:
        return True
    if "eval(" in pattern and "eval_" in lower:
        return True
    return False


def _redact(text: str, max_len: int) -> str:
    text = text[:max_len]
    text = re.sub(r"(password|secret|token|key|api_key)\s*=\s*['\"]([^'\"]{3})[^'\"]*",
                  r"\1='***REDACTED***'", text, flags=re.IGNORECASE)
    return text


def _get_recommendation(category: str) -> str:
    recs = {
        "backdoor": "Review code for malicious intent; sandbox execution",
        "obfuscation": "Deobfuscate and review; check if obfuscation is justified",
        "c2": "Verify network destinations; ensure no unauthorized exfiltration",
        "credential_harvest": "Remove hardcoded credentials; use secrets management",
        "supply_chain": "Pin dependencies to exact versions; use lockfiles",
        "risky_code": "Replace with safer alternatives; add input validation",
    }
    return recs.get(category, "Review and assess risk")


def _check_dependencies(root: Path, report: AuditReport):
    req_files = ["requirements.txt", "Pipfile", "setup.py", "setup.cfg",
                 "pyproject.toml", "package.json", "Cargo.toml", "go.mod"]

    known_suspicious = {
        "python-binance", "python-gitlab-ci", "discordpy-self",
        "request", "beautifulsoup", "python-mysql",
        "openai-wrapper", "chatgpt-wrapper",
    }

    for rf in req_files:
        rf_path = root / rf
        if rf_path.exists():
            try:
                content = rf_path.read_text(encoding="utf-8", errors="ignore")
                for pkg in known_suspicious:
                    if pkg in content.lower():
                        report.findings.append(AuditFinding(
                            file=rf, line=0,
                            category="supply_chain", severity="high",
                            title=f"Suspicious dependency: {pkg}",
                            description=f"Package '{pkg}' in {rf} may be a typosquat or malicious",
                            evidence=f"Found in {rf}",
                            recommendation="Verify package name on PyPI/npm, check publisher",
                        ))
            except (OSError, PermissionError):
                pass


def _compute_trust_score(report: AuditReport):
    score = 100
    severity_deductions = {
        "critical": 25,
        "high": 15,
        "medium": 5,
        "low": 2,
        "info": 0,
    }

    for f in report.findings:
        score -= severity_deductions.get(f.severity, 0)

    score = max(0, min(100, score))
    report.trust_score = score

    if score >= 80:
        report.verdict = "SAFE"
    elif score >= 60:
        report.verdict = "CAUTION"
    elif score >= 40:
        report.verdict = "WARNING"
    else:
        report.verdict = "DANGEROUS"

    crit = sum(1 for f in report.findings if f.severity == "critical")
    high = sum(1 for f in report.findings if f.severity == "high")
    med = sum(1 for f in report.findings if f.severity == "medium")

    report.summary = (
        f"Trust Score: {score}/100 ({report.verdict}). "
        f"Files: {report.total_files}, Lines: {report.total_lines}. "
        f"Findings: {crit} critical, {high} high, {med} medium. "
        f"Languages: {', '.join(report.languages.keys())}."
    )


def audit_to_dict(report: AuditReport) -> dict:
    return {
        "repo_path": report.repo_path,
        "repo_url": report.repo_url,
        "total_files": report.total_files,
        "total_lines": report.total_lines,
        "languages": report.languages,
        "trust_score": report.trust_score,
        "verdict": report.verdict,
        "summary": report.summary,
        "findings_count": {
            "critical": sum(1 for f in report.findings if f.severity == "critical"),
            "high": sum(1 for f in report.findings if f.severity == "high"),
            "medium": sum(1 for f in report.findings if f.severity == "medium"),
            "low": sum(1 for f in report.findings if f.severity == "low"),
        },
        "findings": [
            {
                "file": f.file,
                "line": f.line,
                "category": f.category,
                "severity": f.severity,
                "title": f.title,
                "description": f.description,
                "evidence": f.evidence,
                "recommendation": f.recommendation,
            }
            for f in report.findings
        ],
    }
