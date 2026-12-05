"""
Compliance Mapper — maps findings to security frameworks.
OWASP Top 10 (2021), CWE, and PCI-DSS mapping.
Architecture ref: Blueprint Layer 9 (Report — compliance-ready).
"""
from __future__ import annotations

OWASP_TOP10 = {
    "A01:2021": {
        "id": "A01:2021",
        "name": "Broken Access Control",
        "description": "Restrictions on authenticated users are not properly enforced.",
        "cwe_list": ["CWE-22", "CWE-23", "CWE-35", "CWE-59", "CWE-200",
                      "CWE-201", "CWE-219", "CWE-264", "CWE-275", "CWE-276",
                      "CWE-284", "CWE-285", "CWE-352", "CWE-359", "CWE-377",
                      "CWE-402", "CWE-425", "CWE-441", "CWE-497", "CWE-538",
                      "CWE-540", "CWE-548", "CWE-552", "CWE-566", "CWE-601",
                      "CWE-639", "CWE-651", "CWE-668", "CWE-706", "CWE-862",
                      "CWE-863", "CWE-913", "CWE-922", "CWE-1275"],
    },
    "A02:2021": {
        "id": "A02:2021",
        "name": "Cryptographic Failures",
        "description": "Failures related to cryptography leading to exposure of sensitive data.",
        "cwe_list": ["CWE-261", "CWE-296", "CWE-310", "CWE-319", "CWE-321",
                      "CWE-322", "CWE-323", "CWE-324", "CWE-325", "CWE-326",
                      "CWE-327", "CWE-328", "CWE-329", "CWE-330", "CWE-331",
                      "CWE-335", "CWE-336", "CWE-337", "CWE-338", "CWE-340",
                      "CWE-347", "CWE-523", "CWE-720", "CWE-757", "CWE-759",
                      "CWE-760", "CWE-780", "CWE-818", "CWE-916"],
    },
    "A03:2021": {
        "id": "A03:2021",
        "name": "Injection",
        "description": "Injection flaws such as SQL, NoSQL, OS, and LDAP injection.",
        "cwe_list": ["CWE-20", "CWE-74", "CWE-75", "CWE-77", "CWE-78",
                      "CWE-79", "CWE-80", "CWE-83", "CWE-87", "CWE-88",
                      "CWE-89", "CWE-90", "CWE-91", "CWE-93", "CWE-94",
                      "CWE-95", "CWE-96", "CWE-97", "CWE-98", "CWE-99",
                      "CWE-100", "CWE-113", "CWE-116", "CWE-138", "CWE-184",
                      "CWE-470", "CWE-471", "CWE-564", "CWE-610", "CWE-643",
                      "CWE-644", "CWE-652", "CWE-917"],
    },
    "A04:2021": {
        "id": "A04:2021",
        "name": "Insecure Design",
        "description": "Missing or ineffective control design.",
        "cwe_list": ["CWE-73", "CWE-183", "CWE-209", "CWE-213", "CWE-235",
                      "CWE-256", "CWE-257", "CWE-266", "CWE-269", "CWE-280",
                      "CWE-311", "CWE-312", "CWE-313", "CWE-316", "CWE-419",
                      "CWE-430", "CWE-434", "CWE-444", "CWE-451", "CWE-472",
                      "CWE-501", "CWE-522", "CWE-525", "CWE-539", "CWE-579",
                      "CWE-598", "CWE-602", "CWE-642", "CWE-646", "CWE-650",
                      "CWE-653", "CWE-656", "CWE-657", "CWE-799", "CWE-807",
                      "CWE-840", "CWE-841", "CWE-927", "CWE-1021", "CWE-1173"],
    },
    "A05:2021": {
        "id": "A05:2021",
        "name": "Security Misconfiguration",
        "description": "Missing or improper security hardening.",
        "cwe_list": ["CWE-2", "CWE-11", "CWE-13", "CWE-15", "CWE-16",
                      "CWE-260", "CWE-315", "CWE-520", "CWE-526", "CWE-537",
                      "CWE-541", "CWE-547", "CWE-611", "CWE-614", "CWE-756",
                      "CWE-776", "CWE-942", "CWE-1004", "CWE-1032",
                      "CWE-1174"],
    },
    "A06:2021": {
        "id": "A06:2021",
        "name": "Vulnerable and Outdated Components",
        "description": "Using components with known vulnerabilities.",
        "cwe_list": ["CWE-937", "CWE-1035", "CWE-1104"],
    },
    "A07:2021": {
        "id": "A07:2021",
        "name": "Identification and Authentication Failures",
        "description": "Confirmation of user identity, authentication, and session management.",
        "cwe_list": ["CWE-255", "CWE-259", "CWE-287", "CWE-288", "CWE-290",
                      "CWE-294", "CWE-295", "CWE-297", "CWE-300", "CWE-302",
                      "CWE-304", "CWE-306", "CWE-307", "CWE-346", "CWE-384",
                      "CWE-521", "CWE-613", "CWE-620", "CWE-640", "CWE-798",
                      "CWE-940", "CWE-1216"],
    },
    "A08:2021": {
        "id": "A08:2021",
        "name": "Software and Data Integrity Failures",
        "description": "Code and infrastructure not protecting against integrity violations.",
        "cwe_list": ["CWE-345", "CWE-353", "CWE-426", "CWE-494", "CWE-502",
                      "CWE-565", "CWE-784", "CWE-829", "CWE-830", "CWE-915"],
    },
    "A09:2021": {
        "id": "A09:2021",
        "name": "Security Logging and Monitoring Failures",
        "description": "Insufficient logging, detection, monitoring and active response.",
        "cwe_list": ["CWE-117", "CWE-223", "CWE-532", "CWE-778"],
    },
    "A10:2021": {
        "id": "A10:2021",
        "name": "Server-Side Request Forgery (SSRF)",
        "description": "SSRF occurs when a web app fetches a remote resource without validating the URL.",
        "cwe_list": ["CWE-918"],
    },
}

CWE_TO_OWASP = {}
for cat_id, cat in OWASP_TOP10.items():
    for cwe in cat["cwe_list"]:
        CWE_TO_OWASP[cwe] = cat_id

KEYWORD_TO_OWASP = {
    "sql injection": "A03:2021",
    "sqli": "A03:2021",
    "xss": "A03:2021",
    "cross-site scripting": "A03:2021",
    "command injection": "A03:2021",
    "code injection": "A03:2021",
    "ldap injection": "A03:2021",
    "xpath injection": "A03:2021",
    "template injection": "A03:2021",
    "ssrf": "A10:2021",
    "server-side request": "A10:2021",
    "broken access": "A01:2021",
    "unauthorized access": "A01:2021",
    "directory traversal": "A01:2021",
    "path traversal": "A01:2021",
    "idor": "A01:2021",
    "privilege escalation": "A01:2021",
    "cleartext": "A02:2021",
    "unencrypted": "A02:2021",
    "weak cipher": "A02:2021",
    "weak ssl": "A02:2021",
    "expired cert": "A02:2021",
    "self-signed": "A02:2021",
    "misconfiguration": "A05:2021",
    "default password": "A05:2021",
    "default credential": "A05:2021",
    "directory listing": "A05:2021",
    "debug enabled": "A05:2021",
    "header missing": "A05:2021",
    "x-frame-options": "A05:2021",
    "content-security-policy": "A05:2021",
    "outdated": "A06:2021",
    "eol": "A06:2021",
    "end of life": "A06:2021",
    "cve-": "A06:2021",
    "known vulnerability": "A06:2021",
    "brute force": "A07:2021",
    "weak password": "A07:2021",
    "user enumeration": "A07:2021",
    "session fixation": "A07:2021",
    "deserialization": "A08:2021",
    "insecure deserial": "A08:2021",
}

PCI_DSS_MAP = {
    "A01:2021": ["6.5.8", "7.1", "7.2"],
    "A02:2021": ["3.4", "4.1", "6.5.3"],
    "A03:2021": ["6.5.1"],
    "A04:2021": ["6.3", "6.5"],
    "A05:2021": ["2.2", "6.3.2"],
    "A06:2021": ["6.2"],
    "A07:2021": ["6.5.10", "8.1", "8.2"],
    "A08:2021": ["6.5.8", "11.5"],
    "A09:2021": ["10.1", "10.2", "10.3"],
    "A10:2021": ["6.5.9"],
}


def map_finding_to_owasp(finding: dict) -> str:
    if finding.get("owasp_category"):
        cat = finding["owasp_category"]
        if ":" in cat:
            key = cat.split("-")[0].strip() if "-" in cat else cat
            for owasp_id in OWASP_TOP10:
                if owasp_id.startswith(key) or key.startswith(owasp_id):
                    return owasp_id
        return cat

    cwe = finding.get("cwe", "")
    if cwe and cwe in CWE_TO_OWASP:
        return CWE_TO_OWASP[cwe]

    text = (finding.get("title", "") + " " + finding.get("description", "")).lower()
    for keyword, owasp_id in KEYWORD_TO_OWASP.items():
        if keyword in text:
            return owasp_id

    return ""


def compliance_report(findings: list[dict]) -> dict:
    """Generate compliance mapping report."""
    owasp_hits: dict[str, list[dict]] = {k: [] for k in OWASP_TOP10}
    unmapped = []

    for f in findings:
        owasp_id = map_finding_to_owasp(f)
        if owasp_id and owasp_id in owasp_hits:
            owasp_hits[owasp_id].append(f)
        else:
            unmapped.append(f)

    categories = []
    for cat_id, cat_info in OWASP_TOP10.items():
        hits = owasp_hits[cat_id]
        sev_counts = {}
        for h in hits:
            s = h.get("severity", "info")
            sev_counts[s] = sev_counts.get(s, 0) + 1
        categories.append({
            "id": cat_id,
            "name": cat_info["name"],
            "description": cat_info["description"],
            "findings_count": len(hits),
            "severity_breakdown": sev_counts,
            "status": "fail" if any(
                h.get("severity") in ("critical", "high") for h in hits
            ) else "warn" if hits else "pass",
            "pci_dss": PCI_DSS_MAP.get(cat_id, []),
            "findings": [
                {"title": h["title"], "severity": h["severity"],
                 "target": h.get("target", "")}
                for h in hits
            ],
        })

    total = len(findings)
    mapped = total - len(unmapped)
    fail_count = sum(1 for c in categories if c["status"] == "fail")
    warn_count = sum(1 for c in categories if c["status"] == "warn")
    pass_count = sum(1 for c in categories if c["status"] == "pass")

    return {
        "framework": "OWASP Top 10 (2021)",
        "total_findings": total,
        "mapped_findings": mapped,
        "unmapped_findings": len(unmapped),
        "categories": categories,
        "summary": {
            "fail": fail_count,
            "warn": warn_count,
            "pass": pass_count,
            "compliance_score": int((pass_count / 10) * 100),
        },
    }
