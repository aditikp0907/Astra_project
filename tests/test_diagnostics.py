import time

from fastapi.testclient import TestClient

from app import diagnostics
from app.diagnostics import snapshot, step, trace
from app.main import app


def test_trace_records_nested_steps_in_order():
    with trace("Example", file="report.pdf") as timings:
        with step("Outer"):
            with step("Inner", cve="CVE-2021-44228"):
                time.sleep(0.01)
        with step("Second"):
            pass

    result = timings.to_dict()
    assert result["name"] == "Example"
    assert result["meta"] == {"file": "report.pdf"}
    assert [s["step"] for s in result["steps"]] == ["Outer", "Inner", "Second"]
    assert [s["depth"] for s in result["steps"]] == [1, 2, 1]
    assert result["steps"][1]["meta"] == {"cve": "CVE-2021-44228"}
    assert result["slowest_step"] == "Outer"
    assert result["seconds"] >= 0.01
    assert snapshot()["recent"][0]["name"] == "Example"


def test_failed_step_is_recorded_and_reraised():
    try:
        with trace("Failing"):
            with step("Lookup"):
                raise ValueError("boom")
    except ValueError:
        pass
    recent = snapshot()["recent"][0]
    assert recent["steps"][0]["error"] == "ValueError"


def test_step_outside_trace_is_harmless():
    with step("Alone"):
        pass


def test_slow_threshold_from_environment(monkeypatch):
    monkeypatch.setenv("ASTRA_SLOW_STEP_SECONDS", "0")
    with trace("Slow") as timings:
        with step("Anything"):
            pass
    assert timings.to_dict()["steps"][0]["slow"] is True
    monkeypatch.setenv("ASTRA_SLOW_STEP_SECONDS", "not-a-number")
    assert diagnostics.slow_step_seconds() == 3.0


def test_steps_are_capped(monkeypatch):
    monkeypatch.setattr(diagnostics, "MAX_STEPS", 3)
    with trace("Many") as timings:
        for index in range(5):
            with step(f"Step {index}"):
                pass
    result = timings.to_dict()
    assert len(result["steps"]) == 3
    assert result["truncated"] is True


def test_debug_timings_endpoint_reports_startup():
    client = TestClient(app)
    response = client.get("/api/debug/timings")
    assert response.status_code == 200
    body = response.json()
    assert any(item["step"] == "Prepare database tables" for item in body["startup"])
    assert "recent" in body and "slow_step_seconds" in body
