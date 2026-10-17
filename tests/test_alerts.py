"""Tests for the alert feed (built from the prioritisation history)."""

from fastapi.testclient import TestClient

from app.main import app
from tests.test_decision_integrity import decide
from tests.test_refresh import add_finding, run_refresh, sources  # noqa: F401

client = TestClient(app)


def alerts():
    response = client.get("/api/alerts")
    assert response.status_code == 200
    return response.json()


def test_no_alerts_without_changes(sources):
    add_finding("F1")
    run_refresh()
    assert alerts() == {"alerts": [], "latest_id": 0}


def test_new_kev_listing_and_stale_decision_raise_alerts(sources):
    add_finding("F1")
    decide("F1")
    sources.kev = True
    run_refresh()

    feed = alerts()
    types = [alert["type"] for alert in feed["alerts"]]
    assert set(types) == {"newly_exploited", "decision_stale"}

    exploited = next(a for a in feed["alerts"] if a["type"] == "newly_exploited")
    assert exploited["severity"] == "critical"
    assert exploited["finding_id"] == "F1"
    assert exploited["target"] == "finding"
    assert "CVE-2024-6387" in exploited["title"]

    stale = next(a for a in feed["alerts"] if a["type"] == "decision_stale")
    assert stale["severity"] == "critical"
    assert stale["target"] == "decision-center"
    assert "CISA KEV" in stale["message"]

    assert feed["latest_id"] == max(alert["id"] for alert in feed["alerts"])


def test_epss_rise_that_raises_priority_is_an_alert(sources):
    add_finding("F1")
    sources.epss = 0.95
    run_refresh()

    feed = alerts()
    assert [a["type"] for a in feed["alerts"]] == ["priority_raised"]
    assert feed["alerts"][0]["severity"] == "warning"


def test_priority_decrease_is_not_an_alert(sources):
    sources.epss = 0.95
    add_finding("F1")
    sources.epss = 0.01
    run_refresh()
    assert alerts()["alerts"] == []


def test_limit_is_bounded(sources):
    assert client.get("/api/alerts?limit=100000").status_code == 200
