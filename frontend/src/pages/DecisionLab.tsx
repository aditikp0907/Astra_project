import { useEffect, useMemo, useState } from "react";
import type { Finding } from "../api/findings";

interface DecisionLabProps {
  findings: Finding[];
  selectedFinding?: Finding | null;
}

interface WhatIfResult {
  finding_id: string;
  persisted: boolean;
  current: {
    astra_score: number | null;
    priority: string | null;
    cvss_score: number | null;
  };
  simulated: {
    astra_score: number | null;
    priority: string | null;
    cvss_score: number | null;
    reasons: string[];
    confidence: number | null;
  };
}

interface HistoryItem {
  id: number;
  event_type: string;
  previous_score: number | null;
  new_score: number | null;
  previous_priority: string | null;
  new_priority: string | null;
  decision: string | null;
  reason: string | null;
  created_at: string;
}

const API = "http://127.0.0.1:8000";

const panel: React.CSSProperties = {
  background: "var(--panel, #111827)",
  border: "1px solid var(--border, #263244)",
  borderRadius: 12,
  padding: 20,
};

export default function DecisionLab({
  findings,
  selectedFinding,
}: DecisionLabProps) {
  const [findingId, setFindingId] = useState(
    selectedFinding?.finding_id || findings[0]?.finding_id || "",
  );

  const [internetFacing, setInternetFacing] =
    useState<boolean | null>(null);
  const [assetCriticality, setAssetCriticality] = useState("");
  const [dataSensitivity, setDataSensitivity] = useState("");
  const [confidentiality, setConfidentiality] = useState("");
  const [integrity, setIntegrity] = useState("");
  const [availability, setAvailability] = useState("");

  const [whatIf, setWhatIf] = useState<WhatIfResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const [decision, setDecision] = useState("");
  const [reason, setReason] = useState("");
  const [expiryDate, setExpiryDate] = useState("");
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState("");

  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [historyError, setHistoryError] = useState("");

  const finding = useMemo(
    () => findings.find((item) => item.finding_id === findingId) || null,
    [findings, findingId],
  );

  useEffect(() => {
    if (selectedFinding?.finding_id) {
      setFindingId(selectedFinding.finding_id);
    }
  }, [selectedFinding?.finding_id]);

  const loadHistory = async () => {
    if (!finding) return;

    try {
      setHistoryError("");

      const response = await fetch(
        `${API}/api/decision-lab/history/${encodeURIComponent(
          finding.finding_id,
        )}`,
      );

      if (response.status === 404) {
        setHistory([]);
        return;
      }

      if (!response.ok) {
        throw new Error("Unable to load prioritization history.");
      }

      const data = await response.json();
      setHistory(data.history || []);
    } catch (err) {
      setHistoryError(
        err instanceof Error
          ? err.message
          : "Unable to load prioritization history.",
      );
    }
  };

  useEffect(() => {
    void loadHistory();
  }, [findingId]);

  const runWhatIf = async () => {
    if (!finding) return;

    setLoading(true);
    setError("");
    setWhatIf(null);

    try {
      const response = await fetch(
        `${API}/api/decision-lab/what-if/${encodeURIComponent(
          finding.finding_id,
        )}`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            internet_facing: internetFacing,
            asset_criticality: assetCriticality || null,
            data_sensitivity: dataSensitivity || null,
            confidentiality: confidentiality || null,
            integrity: integrity || null,
            availability: availability || null,
          }),
        },
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data?.detail?.message ||
            data?.detail ||
            "What-If simulation failed.",
        );
      }

      setWhatIf(data);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "What-If simulation failed.",
      );
    } finally {
      setLoading(false);
    }
  };

  const saveDecision = async () => {
    if (!finding) return;

    if (!reason.trim()) {
      setMessage("Reason is required.");
      return;
    }

    setSaving(true);
    setMessage("");

    try {
      const response = await fetch(
        `${API}/api/decision-lab/acceptance/${encodeURIComponent(
          finding.finding_id,
        )}`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            decision,
            reason: reason.trim(),
            expiry_date: expiryDate || null,
          }),
        },
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data?.detail?.message ||
            data?.detail ||
            "Unable to save risk decision.",
        );
      }

      setMessage("Risk decision saved successfully.");
      await loadHistory();
    } catch (err) {
      setMessage(
        err instanceof Error
          ? err.message
          : "Unable to save risk decision.",
      );
    } finally {
      setSaving(false);
    }
  };

  if (!findings.length) {
    return (
      <div style={panel}>
        <h2>Decision Lab</h2>
        <p>No findings are available.</p>
      </div>
    );
  }

  return (
    <div className="decision-lab-page" style={{ display: "grid", gap: 20 }}>
      <style>{`
        .decision-lab-page select,
        .decision-lab-page input,
        .decision-lab-page textarea {
          background: #0b1220 !important;
          color: #e5e7eb !important;
          border: 1px solid #263244 !important;
          border-radius: 8px !important;
          box-sizing: border-box !important;
          color-scheme: dark !important;
        }

        .decision-lab-page select {
          width: 100%;
          min-height: 40px;
          padding: 9px 12px !important;
          cursor: pointer;
        }

        .decision-lab-page select option {
          background: #0b1220 !important;
          color: #e5e7eb !important;
        }

        .decision-lab-page input[type="date"] {
          width: 100%;
          min-height: 40px;
          padding: 9px 12px !important;
        }

        .decision-lab-page textarea {
          width: 100% !important;
          min-height: 150px !important;
          padding: 12px 14px !important;
          resize: vertical;
          line-height: 1.6;
          font-family: inherit;
          font-size: 14px;
          caret-color: #22d3ee !important;
        }

        .decision-lab-page select:focus,
        .decision-lab-page input:focus,
        .decision-lab-page textarea:focus {
          outline: none !important;
          border-color: #22d3ee !important;
          box-shadow: 0 0 0 2px rgba(34, 211, 238, 0.12) !important;
        }

        .decision-lab-page textarea::placeholder {
          color: #64748b !important;
          opacity: 1;
        }
      `}</style>
      <div>
        <h1 style={{ marginBottom: 6 }}>Decision Lab</h1>
        <p style={{ opacity: 0.7, marginTop: 0 }}>
          Simulate context, record analyst decisions, and review
          prioritization history. CVSS remains authoritative and unchanged.
        </p>
      </div>

      <div style={panel}>
        <label>
          Finding
          <select
            value={findingId}
            onChange={(event) => {
              setFindingId(event.target.value);
              setWhatIf(null);
              setError("");
            }}
            style={{
              display: "block",
              width: "100%",
              padding: 10,
              marginTop: 6,
            }}
          >
            {findings.map((item) => (
              <option key={item.finding_id} value={item.finding_id}>
                {item.title || "Untitled Finding"} - {item.finding_id}
              </option>
            ))}
          </select>
        </label>
      </div>

      {finding && (
        <>
          <section style={panel}>
            <h2>1. What-If Analysis</h2>

            <p style={{ opacity: 0.7 }}>
              Changes are temporary. ASTRA evaluates a deep copy through the
              real reasoning engine. The original finding is not saved.
            </p>

            <div
              style={{
                display: "grid",
                gridTemplateColumns:
                  "repeat(auto-fit, minmax(190px, 1fr))",
                gap: 14,
              }}
            >
              <label>
                Internet Facing
                <select
                  value={
                    internetFacing === null
                      ? ""
                      : internetFacing
                        ? "true"
                        : "false"
                  }
                  onChange={(event) =>
                    setInternetFacing(
                      event.target.value === ""
                        ? null
                        : event.target.value === "true",
                    )
                  }
                  style={{
                    display: "block",
                    width: "100%",
                    padding: 9,
                  }}
                >
                  <option value="">Keep current</option>
                  <option value="true">Yes</option>
                  <option value="false">No</option>
                </select>
              </label>

              <label>
                Asset Criticality
                <select
                  value={assetCriticality}
                  onChange={(event) =>
                    setAssetCriticality(event.target.value)
                  }
                  style={{
                    display: "block",
                    width: "100%",
                    padding: 9,
                  }}
                >
                  <option value="">Keep current</option>
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                </select>
              </label>

              <label>
                Data Sensitivity
                <select
                  value={dataSensitivity}
                  onChange={(event) =>
                    setDataSensitivity(event.target.value)
                  }
                  style={{
                    display: "block",
                    width: "100%",
                    padding: 9,
                  }}
                >
                  <option value="">Keep current</option>
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                </select>
              </label>

              <label>
                Confidentiality
                <select
                  value={confidentiality}
                  onChange={(event) =>
                    setConfidentiality(event.target.value)
                  }
                  style={{
                    display: "block",
                    width: "100%",
                    padding: 9,
                  }}
                >
                  <option value="">Keep current</option>
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                </select>
              </label>

              <label>
                Integrity
                <select
                  value={integrity}
                  onChange={(event) =>
                    setIntegrity(event.target.value)
                  }
                  style={{
                    display: "block",
                    width: "100%",
                    padding: 9,
                  }}
                >
                  <option value="">Keep current</option>
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                </select>
              </label>

              <label>
                Availability
                <select
                  value={availability}
                  onChange={(event) =>
                    setAvailability(event.target.value)
                  }
                  style={{
                    display: "block",
                    width: "100%",
                    padding: 9,
                  }}
                >
                  <option value="">Keep current</option>
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                </select>
              </label>
            </div>

            <button
              onClick={() => void runWhatIf()}
              disabled={loading}
              style={{ marginTop: 18, padding: "10px 18px" }}
            >
              {loading ? "Simulating..." : "Run What-If"}
            </button>

            {error && (
              <p style={{ color: "#ef4444" }}>{error}</p>
            )}

            {whatIf && (
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns:
                    "repeat(auto-fit, minmax(180px, 1fr))",
                  gap: 12,
                  marginTop: 20,
                }}
              >
                <div style={panel}>
                  <strong>Current ASTRA</strong>
                  <div style={{ fontSize: 28, marginTop: 8 }}>
                    {whatIf.current.astra_score ?? "-”"}
                  </div>
                  <div>{whatIf.current.priority || "-”"}</div>
                </div>

                <div style={panel}>
                  <strong>Simulated ASTRA</strong>
                  <div style={{ fontSize: 28, marginTop: 8 }}>
                    {whatIf.simulated.astra_score ?? "-”"}
                  </div>
                  <div>{whatIf.simulated.priority || "-”"}</div>
                </div>

                <div style={panel}>
                  <strong>CVSS</strong>
                  <div style={{ fontSize: 28, marginTop: 8 }}>
                    {whatIf.current.cvss_score ?? "-”"}
                  </div>
                  <div style={{ opacity: 0.7 }}>
                    Unchanged
                  </div>
                </div>
              </div>
            )}
          </section>

          <section style={panel}>
            <h2>2. Risk Acceptance</h2>

            <p style={{ opacity: 0.7 }}>
              Analyst governance decision. A reason is mandatory.
            </p>

            <div
              style={{
                display: "grid",
                gridTemplateColumns:
                  "repeat(auto-fit, minmax(220px, 1fr))",
                gap: 14,
              }}
            >
              <label>
                Decision
                <select
                  value={decision}
                  onChange={(event) =>
                    setDecision(event.target.value)
                  }
                  style={{
                    display: "block",
                    width: "100%",
                    padding: 9,
                  }}
                >
                  <option value="">Select decision</option>
                  <option value="accepted">Accepted</option>
                  <option value="deferred">Deferred</option>
                  <option value="cleared">Cleared</option>
                </select>
              </label>

              <label>
                Expiry Date
                <input
                  type="date"
                  value={expiryDate}
                  onChange={(event) =>
                    setExpiryDate(event.target.value)
                  }
                  style={{
                    display: "block",
                    width: "100%",
                    padding: 9,
                  }}
                />
              </label>
            </div>

            <label
              style={{
                display: "block",
                marginTop: 14,
              }}
            >
              Reason
              <textarea
                value={reason}
                onChange={(event) =>
                  setReason(event.target.value)
                }
                placeholder="Explain the analyst decision..."
                rows={4}
                style={{
                  display: "block",
                  width: "100%",
                  padding: 10,
                  marginTop: 6,
                  resize: "vertical",
                }}
              />
            </label>

            <button
              onClick={() => void saveDecision()}
              disabled={saving}
              style={{
                marginTop: 14,
                padding: "10px 18px",
              }}
            >
              {saving ? "Saving..." : "Save Risk Decision"}
            </button>

            {message && <p>{message}</p>}
          </section>

          <section style={panel}>
            <h2>3. Prioritization History</h2>

            <p style={{ opacity: 0.7 }}>
              Persistent analyst governance events for this finding.
              What-If simulations are not stored as risk changes.
            </p>

            {historyError && (
              <p style={{ color: "#ef4444" }}>
                {historyError}
              </p>
            )}

            {!history.length && !historyError && (
              <p style={{ opacity: 0.6 }}>
                No prioritization or governance events recorded yet.
              </p>
            )}

            {history.map((item) => (
              <div
                key={item.id}
                style={{
                  borderTop:
                    "1px solid var(--border, #263244)",
                  padding: "12px 0",
                }}
              >
                <strong>
                  {item.event_type.replaceAll("_", " ")}
                </strong>

                <div style={{ opacity: 0.8, marginTop: 4 }}>
                  {item.previous_score ?? "-”"}
                  {" -’ "}
                  {item.new_score ?? "-”"}
                  {" - "}
                  {item.previous_priority || "-”"}
                  {" -’ "}
                  {item.new_priority || "-”"}
                </div>

                {item.decision && (
                  <div style={{ marginTop: 4 }}>
                    Decision: {item.decision}
                  </div>
                )}

                {item.reason && (
                  <div style={{ marginTop: 4 }}>
                    Reason: {item.reason}
                  </div>
                )}

                <div
                  style={{
                    opacity: 0.55,
                    marginTop: 4,
                  }}
                >
                  {new Date(
                    item.created_at,
                  ).toLocaleString()}
                </div>
              </div>
            ))}
          </section>
        </>
      )}
    </div>
  );
}




