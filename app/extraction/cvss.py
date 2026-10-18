"""
CVSS v3.0 / v3.1 base score from a vector string.

Many VAPT reports state a CVSS vector without the number, or with a
number that does not match the vector. The base score is a fixed function
of the vector (FIRST CVSS v3.1 specification, section 7), so computing it
is not inference. CVSS v4.0 scores need FIRST's lookup tables and are not
computed: a v4.0 vector without a stated score stays unscored.
"""

import math
import re


_VECTOR = re.compile(r"CVSS:3\.[01]((?:/[A-Z]{1,3}:[A-Z])+)")

_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}
_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def find_vector(text: str) -> str | None:
    """The first CVSS v3 vector in the text, normalised."""
    match = _VECTOR.search(text)
    if not match:
        return None
    return match.group(0)


def base_score(vector: str | None) -> float | None:
    """Base score of a CVSS v3.x vector, or None when it is not valid."""
    if not vector:
        return None

    vector = vector.strip()
    if not re.match(r"^CVSS:3\.[01]/", vector):
        return None

    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        if ":" not in part:
            return None
        key, value = part.split(":", 1)
        metrics[key] = value

    if any(key not in metrics for key in _REQUIRED):
        return None

    try:
        scope = metrics["S"]
        if scope not in ("U", "C"):
            return None

        iss = 1 - (
            (1 - _WEIGHTS["C"][metrics["C"]])
            * (1 - _WEIGHTS["I"][metrics["I"]])
            * (1 - _WEIGHTS["A"][metrics["A"]])
        )

        if scope == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15

        exploitability = (
            8.22
            * _WEIGHTS["AV"][metrics["AV"]]
            * _WEIGHTS["AC"][metrics["AC"]]
            * _PR[scope][metrics["PR"]]
            * _WEIGHTS["UI"][metrics["UI"]]
        )
    except KeyError:
        return None

    if impact <= 0:
        return 0.0

    if scope == "U":
        return _round_up(min(impact + exploitability, 10))
    return _round_up(min(1.08 * (impact + exploitability), 10))


def _round_up(value: float) -> float:
    """CVSS v3.1 Roundup: smallest one-decimal number >= value."""
    integer = round(value * 100000)
    if integer % 10000 == 0:
        return integer / 100000.0
    return (math.floor(integer / 10000) + 1) / 10.0
