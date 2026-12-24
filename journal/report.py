"""Turn a finding into a Markdown report."""

from .redact import redact

SECTIONS = [
    ("Summary", "summary"),
    ("Steps to reproduce", "steps"),
    ("Impact", "impact"),
    ("Suggested fix", "remediation"),
]


def code(text):
    """Inline code, so <tags> and underscores survive the Markdown renderer."""
    return f"`` {text} ``" if "`" in text else f"`{text}`"


def build_report(finding, mask=True):
    def clean(text):
        text = text.replace("\r\n", "\n").strip()
        return redact(text) if mask else text

    severity = "Not scored"
    if finding.severity:
        severity = f"{finding.severity.title()} ({finding.cvss_score})"

    facts = [
        ("Target", finding.target.name),
        ("Severity", severity),
        ("CVSS", finding.cvss_vector and code(finding.cvss_vector)),
        ("Class", finding.get_vuln_class_display()),
        ("Endpoint", finding.endpoint and code(clean(finding.endpoint))),
    ]
    lines = [f"# {clean(finding.title)}", ""]
    lines += [f"- **{label}:** {value}" for label, value in facts if value]

    for heading, field in SECTIONS:
        body = clean(getattr(finding, field))
        if body:
            lines += ["", f"## {heading}", "", body]

    evidence = finding.evidence.all()
    if evidence:
        lines += ["", "## Evidence", ""]
        for item in evidence:
            note = f": {clean(item.note)}" if item.note else ""
            lines.append(f"- {code(clean(item.name))} (SHA-256 `{item.sha256}`){note}")

    return "\n".join(lines) + "\n"
