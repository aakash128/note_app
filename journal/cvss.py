"""CVSS v3.1 base score, following the equations in the FIRST specification."""

PREFIX = "CVSS:3.1/"

# metric: (label, {code: (name, weight)})
METRICS = {
    "AV": ("Attack vector", {
        "N": ("Network", 0.85), "A": ("Adjacent", 0.62),
        "L": ("Local", 0.55), "P": ("Physical", 0.2),
    }),
    "AC": ("Attack complexity", {"L": ("Low", 0.77), "H": ("High", 0.44)}),
    "PR": ("Privileges required", {"N": ("None", 0.85), "L": ("Low", 0.62), "H": ("High", 0.27)}),
    "UI": ("User interaction", {"N": ("None", 0.85), "R": ("Required", 0.62)}),
    "S": ("Scope", {"U": ("Unchanged", None), "C": ("Changed", None)}),
    "C": ("Confidentiality", {"H": ("High", 0.56), "L": ("Low", 0.22), "N": ("None", 0.0)}),
    "I": ("Integrity", {"H": ("High", 0.56), "L": ("Low", 0.22), "N": ("None", 0.0)}),
    "A": ("Availability", {"H": ("High", 0.56), "L": ("Low", 0.22), "N": ("None", 0.0)}),
}

# Low and High privileges count for more when the scope changes.
PR_WHEN_SCOPE_CHANGES = {"N": 0.85, "L": 0.68, "H": 0.5}


def build(values):
    """{"AV": "N", ...} -> "CVSS:3.1/AV:N/..." """
    return PREFIX + "/".join(f"{key}:{values[key]}" for key in METRICS)


def parse(vector):
    """The reverse of build(). Raises ValueError on anything malformed."""
    if not vector.startswith(PREFIX):
        raise ValueError("not a CVSS 3.1 vector")
    parts = vector[len(PREFIX):].split("/")
    values = dict(part.split(":", 1) for part in parts)
    if len(parts) != len(METRICS) or set(values) != set(METRICS):
        raise ValueError("a base vector needs exactly the eight base metrics")
    for key, code in values.items():
        if code not in METRICS[key][1]:
            raise ValueError(f"unknown value {code!r} for {key}")
    return values


def roundup(value):
    """Round up to one decimal place, as defined in appendix A of the spec."""
    scaled = round(value * 100_000)
    if scaled % 10_000 == 0:
        return scaled / 100_000
    return (scaled // 10_000 + 1) / 10


def base_score(vector):
    picked = parse(vector)
    changed = picked["S"] == "C"

    def weight(key):
        return METRICS[key][1][picked[key]][1]

    iss = 1 - (1 - weight("C")) * (1 - weight("I")) * (1 - weight("A"))
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0

    privileges = PR_WHEN_SCOPE_CHANGES[picked["PR"]] if changed else weight("PR")
    exploitability = 8.22 * weight("AV") * weight("AC") * privileges * weight("UI")
    total = impact + exploitability
    if changed:
        total *= 1.08
    return roundup(min(total, 10))


def severity(score):
    """Qualitative rating for a score. Empty when there is no score."""
    if score is None:
        return ""
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score > 0:
        return "low"
    return "none"
