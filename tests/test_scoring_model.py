"""
Property tests for ASTRA Scoring Model 2.0 (app/reasoning/engine.py).

Run from the project root:  python -m pytest tests
"""

import itertools

import pytest

from app.domain.models.canonical_finding import (
    AssetContext,
    CanonicalFinding,
    ImpactContext,
    ThreatContext,
    VulnerabilityContext,
)
from app.reasoning import engine
from app.reasoning.engine import calculate_priority


def make(
    cvss=None,
    epss=None,
    kev=None,
    internet=None,
    criticality=None,
    sensitivity=None,
    confidentiality=None,
    integrity=None,
    availability=None,
    cve="CVE-2024-0001",
    **threat,
):
    return CanonicalFinding(
        finding_id="TEST",
        vulnerability=VulnerabilityContext(cve_id=cve, cvss_score=cvss),
        threat=ThreatContext(epss_score=epss, kev_listed=kev, **threat),
        asset=AssetContext(
            internet_facing=internet,
            criticality=criticality,
            data_sensitivity=sensitivity,
        ),
        impact=ImpactContext(
            confidentiality=confidentiality,
            integrity=integrity,
            availability=availability,
        ),
    )


def score(**kwargs):
    return calculate_priority(make(**kwargs)).astra_score


CVSS_VALUES = [None, 0.0, 3.1, 5.0, 7.5, 9.8, 10.0]
EPSS_VALUES = [None, 0.0005, 0.02, 0.15, 0.5, 0.95]
KEV_VALUES = [None, False, True]
INTERNET_VALUES = [None, False, True]
LEVEL_VALUES = [None, "low", "medium", "high", "critical"]


# ------------------------------------------------------------
# Bounds and structure
# ------------------------------------------------------------

def test_scores_stay_within_bounds_across_input_space():
    for cvss, epss, kev, internet, level in itertools.product(
        CVSS_VALUES, EPSS_VALUES, KEV_VALUES, INTERNET_VALUES, LEVEL_VALUES
    ):
        result = calculate_priority(
            make(cvss=cvss, epss=epss, kev=kev, internet=internet, criticality=level)
        )
        assert 0 <= result.astra_score <= 100
        assert 0 <= result.confidence <= 100
        assert result.priority is not None
        assert result.model_version == engine.MODEL_VERSION


def test_factor_contributions_add_up_to_score():
    result = calculate_priority(
        make(cvss=7.5, epss=0.2, kev=False, internet=False, criticality="medium")
    )
    total = sum(factor.contribution for factor in result.factors)
    assert abs(total - result.astra_score) <= 1
    assert {f.name for f in result.factors} == set(engine.WEIGHTS)


def test_weights_sum_to_one():
    assert sum(engine.WEIGHTS.values()) == pytest.approx(1.0)


def test_priority_follows_thresholds():
    for cvss, epss, kev, internet, level in itertools.product(
        CVSS_VALUES, EPSS_VALUES, KEV_VALUES, INTERNET_VALUES, LEVEL_VALUES
    ):
        result = calculate_priority(
            make(cvss=cvss, epss=epss, kev=kev, internet=internet, criticality=level)
        )
        if result.astra_score >= engine.HIGH_THRESHOLD:
            assert result.priority.value == "HIGH"
        elif result.astra_score >= engine.MEDIUM_THRESHOLD:
            assert result.priority.value == "MEDIUM"
        else:
            assert result.priority.value == "LOW"


# ------------------------------------------------------------
# Monotonicity: more risk evidence never lowers the score
# ------------------------------------------------------------

@pytest.mark.parametrize("epss", EPSS_VALUES)
@pytest.mark.parametrize("internet", INTERNET_VALUES)
def test_higher_cvss_never_lowers_score(epss, internet):
    known = [c for c in CVSS_VALUES if c is not None]
    scores = [score(cvss=c, epss=epss, internet=internet) for c in known]
    assert scores == sorted(scores)


@pytest.mark.parametrize("cvss", CVSS_VALUES)
def test_higher_epss_never_lowers_score(cvss):
    known = [e for e in EPSS_VALUES if e is not None]
    scores = [score(cvss=cvss, epss=e, kev=False) for e in known]
    assert scores == sorted(scores)


@pytest.mark.parametrize("cvss", CVSS_VALUES)
@pytest.mark.parametrize("epss", EPSS_VALUES)
def test_kev_listing_never_lowers_score(cvss, epss):
    assert score(cvss=cvss, epss=epss, kev=True) >= score(cvss=cvss, epss=epss, kev=False)


@pytest.mark.parametrize("cvss", CVSS_VALUES)
def test_internet_facing_scores_at_least_internal(cvss):
    assert score(cvss=cvss, internet=True) >= score(cvss=cvss, internet=False)


def test_higher_business_impact_never_lowers_score():
    levels = ["low", "medium", "high", "critical"]
    scores = [score(cvss=7.0, criticality=level) for level in levels]
    assert scores == sorted(scores)


# ------------------------------------------------------------
# Evidence handling
# ------------------------------------------------------------

def test_kev_listed_is_always_high_priority():
    for cvss, internet, level in itertools.product(
        CVSS_VALUES, INTERNET_VALUES, LEVEL_VALUES
    ):
        result = calculate_priority(
            make(cvss=cvss, kev=True, internet=internet, criticality=level)
        )
        assert result.priority.value == "HIGH"


def test_exploited_in_wild_counts_like_kev():
    assert score(cvss=5.0, exploited_in_wild=True) == score(cvss=5.0, kev=True)


def test_kev_and_high_epss_are_not_double_counted():
    # Both describe exploitation; KEV already means likelihood 1.0.
    assert score(cvss=9.0, kev=True, epss=0.95) == score(cvss=9.0, kev=True, epss=0.0005)


def test_unknown_context_is_not_treated_as_safe():
    unknown = score(cvss=9.8)
    known_low = score(cvss=9.8, epss=0.0005, kev=False, internet=False, criticality="low")
    assert unknown > known_low


def test_unknown_values_are_named_in_reasons():
    reasons = calculate_priority(make(cve=None)).reasons
    assert any("Technical severity unknown" in r for r in reasons)
    assert any("Exploitation likelihood unknown" in r for r in reasons)
    assert any("Exposure unknown" in r for r in reasons)
    assert any("Business impact unknown" in r for r in reasons)


def test_metadata_does_not_change_the_score():
    base = score(cvss=8.0, epss=0.2, internet=True)
    with_metadata = score(
        cvss=8.0,
        epss=0.2,
        internet=True,
        attack_technique="T1190",
        cti_available=True,
        threat_actor="APT-X",
        campaign="Campaign",
        malware="Malware",
    )
    assert with_metadata == base


def test_business_impact_uses_highest_level_not_sum():
    single = score(cvss=6.0, criticality="high")
    stacked = score(
        cvss=6.0,
        criticality="high",
        sensitivity="high",
        confidentiality="high",
        integrity="high",
        availability="high",
    )
    assert stacked == single


def test_critical_criticality_is_recognised():
    assert score(cvss=6.0, criticality="critical") > score(cvss=6.0, criticality="high")


# ------------------------------------------------------------
# Confidence
# ------------------------------------------------------------

def test_confidence_is_full_with_complete_evidence():
    result = calculate_priority(
        make(cvss=7.0, epss=0.2, kev=False, internet=True, criticality="medium")
    )
    assert result.confidence == 100


def test_confidence_is_zero_without_evidence():
    result = calculate_priority(make(cve=None))
    assert result.confidence == 0
    assert any("Limited evidence" in r for r in result.reasons)


def test_epss_without_kev_check_is_partial_evidence():
    checked = calculate_priority(make(cvss=7.0, epss=0.2, kev=False)).confidence
    unchecked = calculate_priority(make(cvss=7.0, epss=0.2, kev=None)).confidence
    assert unchecked < checked


# ------------------------------------------------------------
# Input validation and integrity
# ------------------------------------------------------------

@pytest.mark.parametrize("bad_cvss", [-1.0, 10.5, 15.0, float("nan")])
def test_invalid_cvss_is_ignored_with_reason(bad_cvss):
    result = calculate_priority(make(cvss=bad_cvss))
    assert any("Ignored invalid CVSS" in r for r in result.reasons)
    severity = next(f for f in result.factors if f.name == "technical_severity")
    assert severity.source == "default"


@pytest.mark.parametrize("bad_epss", [-0.1, 1.5, 3.0])
def test_invalid_epss_is_ignored_with_reason(bad_epss):
    result = calculate_priority(make(epss=bad_epss))
    assert any("Ignored invalid EPSS" in r for r in result.reasons)


def test_unrecognised_level_is_ignored_with_reason():
    result = calculate_priority(make(criticality="extreme"))
    assert any("unrecognised asset criticality" in r for r in result.reasons)


def test_levels_are_case_and_whitespace_insensitive():
    assert score(cvss=6.0, criticality=" HIGH ") == score(cvss=6.0, criticality="high")


def test_cvss_is_never_modified():
    finding = make(cvss=9.8, kev=True, internet=True, criticality="high")
    calculate_priority(finding)
    assert finding.vulnerability.cvss_score == 9.8


def test_engine_is_deterministic():
    finding = make(cvss=7.3, epss=0.12, kev=False, internet=True, criticality="medium")
    first = calculate_priority(finding).model_dump()
    second = calculate_priority(finding).model_dump()
    assert first == second
