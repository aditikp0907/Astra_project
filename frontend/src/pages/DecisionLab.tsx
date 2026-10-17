import { useEffect, useMemo, useState } from "react";
import type { Finding } from "../api/findings";
import { FlaskConical, Gavel, History, Play, Save, SlidersHorizontal } from "lucide-react";
import PageContainer from "../components/PageContainer";
import { ui } from "../components/ui";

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

  const header = {
    eyebrow: "Governance simulation",
    icon: <FlaskConical size={13} />,
    title: "Decision Lab",
    description:
      "Simulate context changes, record analyst risk decisions and review prioritisation history. CVSS remains authoritative and unchanged.",
  };

  if (!findings.length) {
    return (
      <PageContainer {...header}>
        <div className={`${ui.panel} p-6 text-sm text-slate-500`}>
          No findings are available. Add a finding to use the Decision Lab.
        </div>
      </PageContainer>
    );
  }

  const saved = message === "Risk decision saved successfully.";

  return (
    <PageContainer
      {...header}
      actions={
        <select
          value={findingId}
          onChange={(event) => {
            setFindingId(event.target.value);
            setWhatIf(null);
            setError("");
          }}
          className="h-10 min-w-[280px] rounded-lg border border-slate-800 bg-[#070c13] px-3 text-xs text-slate-300 outline-none focus:border-cyan-400/30"
        >
          {findings.map((item) => (
            <option key={item.finding_id} value={item.finding_id}>
              {item.title || "Untitled finding"} · {item.finding_id}
            </option>
          ))}
        </select>
      }
    >
      {finding && (
        <div className="space-y-6">
          <section className={ui.panel}>
            <div className={ui.panelHeader}>
              <div className={ui.eyebrow}>
                <SlidersHorizontal size={13} />
                01 · What-if analysis
              </div>
              <h2 className={ui.sectionTitle}>Simulate environmental context</h2>
              <p className={ui.sectionDescription}>
                Changes are temporary. ASTRA re-runs its reasoning on a copy
                of the finding; the original finding is not saved.
              </p>
            </div>

            <div className={ui.panelBody}>
              <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-6">
                <label className="space-y-2">
                  <span className={ui.label}>Internet-facing</span>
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
                    className={ui.input}
                  >
                    <option value="">Keep current</option>
                    <option value="true">Yes</option>
                    <option value="false">No</option>
                  </select>
                </label>

                <LevelSelect
                  label="Asset criticality"
                  value={assetCriticality}
                  onChange={setAssetCriticality}
                />
                <LevelSelect
                  label="Data sensitivity"
                  value={dataSensitivity}
                  onChange={setDataSensitivity}
                />
                <LevelSelect
                  label="Confidentiality"
                  value={confidentiality}
                  onChange={setConfidentiality}
                />
                <LevelSelect
                  label="Integrity"
                  value={integrity}
                  onChange={setIntegrity}
                />
                <LevelSelect
                  label="Availability"
                  value={availability}
                  onChange={setAvailability}
                />
              </div>

              <button
                onClick={() => void runWhatIf()}
                disabled={loading}
                className={`mt-6 ${ui.buttonPrimary}`}
              >
                <Play size={13} />
                {loading ? "Simulating..." : "Run what-if"}
              </button>

              {error && <div className={`mt-5 ${ui.error}`}>{error}</div>}

              {whatIf && (
                <div className="mt-6 grid gap-6 lg:grid-cols-[1fr_1fr]">
                  <div className="grid grid-cols-3 gap-3">
                    <ResultBox
                      label="Current ASTRA"
                      value={whatIf.current.astra_score}
                      detail={whatIf.current.priority}
                    />
                    <ResultBox
                      label="Simulated ASTRA"
                      value={whatIf.simulated.astra_score}
                      detail={whatIf.simulated.priority}
                      highlight
                    />
                    <ResultBox
                      label="CVSS"
                      value={whatIf.current.cvss_score}
                      detail="Unchanged"
                    />
                  </div>

                  <div className={`${ui.inset} p-4`}>
                    <div className={ui.label}>Simulated reasoning</div>
                    {whatIf.simulated.reasons.length ? (
                      <ul className="mt-3 space-y-1.5">
                        {whatIf.simulated.reasons.map((item) => (
                          <li key={item} className={ui.muted}>
                            {item}
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p className={`mt-3 ${ui.muted}`}>
                        No reasoning factors were triggered.
                      </p>
                    )}
                  </div>
                </div>
              )}
            </div>
          </section>

          <section className={ui.panel}>
            <div className={ui.panelHeader}>
              <div className={ui.eyebrow}>
                <Gavel size={13} />
                02 · Risk acceptance
              </div>
              <h2 className={ui.sectionTitle}>Record an analyst decision</h2>
              <p className={ui.sectionDescription}>
                Governance decisions are stored with a mandatory reason.
              </p>
            </div>

            <div className={ui.panelBody}>
              <div className="grid gap-4 md:grid-cols-2">
                <label className="space-y-2">
                  <span className={ui.label}>Decision</span>
                  <select
                    value={decision}
                    onChange={(event) => setDecision(event.target.value)}
                    className={ui.input}
                  >
                    <option value="">Select decision</option>
                    <option value="accepted">Accepted</option>
                    <option value="deferred">Deferred</option>
                    <option value="cleared">Cleared</option>
                  </select>
                </label>

                <label className="space-y-2">
                  <span className={ui.label}>Expiry date</span>
                  <input
                    type="date"
                    value={expiryDate}
                    onChange={(event) => setExpiryDate(event.target.value)}
                    className={`${ui.input} [color-scheme:dark]`}
                  />
                </label>
              </div>

              <label className="mt-4 block space-y-2">
                <span className={ui.label}>Decision reason</span>
                <textarea
                  value={reason}
                  onChange={(event) => setReason(event.target.value)}
                  placeholder="Explain the analyst decision..."
                  rows={4}
                  className={`${ui.input} min-h-[120px] resize-y leading-5`}
                />
              </label>

              <button
                onClick={() => void saveDecision()}
                disabled={saving}
                className={`mt-6 ${ui.buttonPrimary}`}
              >
                <Save size={13} />
                {saving ? "Saving..." : "Save risk decision"}
              </button>

              {message && (
                <div className={`mt-5 ${saved ? ui.success : ui.error}`}>
                  {message}
                </div>
              )}
            </div>
          </section>

          <section className={ui.panel}>
            <div className={ui.panelHeader}>
              <div className={ui.eyebrow}>
                <History size={13} />
                03 · Prioritisation history
              </div>
              <h2 className={ui.sectionTitle}>Decision history</h2>
              <p className={ui.sectionDescription}>
                Persistent governance events for this finding. What-if
                simulations are not stored.
              </p>
            </div>

            <div className={`${ui.panelBody} space-y-2.5`}>
              {historyError && <div className={ui.error}>{historyError}</div>}

              {!history.length && !historyError && (
                <p className={ui.muted}>
                  No prioritisation or governance events recorded yet.
                </p>
              )}

              {history.map((item) => (
                <div key={item.id} className={`${ui.inset} p-4`}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-medium capitalize text-slate-200">
                      {item.event_type.replaceAll("_", " ")}
                    </span>
                    <span className="text-[10px] text-slate-600">
                      {new Date(item.created_at).toLocaleString()}
                    </span>
                  </div>

                  <div className="mt-2 text-[11px] text-slate-500">
                    Score {item.previous_score ?? "—"} → {item.new_score ?? "—"}
                    {" · "}
                    Priority {item.previous_priority || "—"} →{" "}
                    {item.new_priority || "—"}
                  </div>

                  {item.decision && (
                    <div className="mt-1 text-[11px] text-slate-400">
                      Decision: <span className="capitalize">{item.decision}</span>
                    </div>
                  )}

                  {item.reason && (
                    <div className="mt-1 text-[11px] text-slate-400">
                      Reason: {item.reason}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </section>
        </div>
      )}
    </PageContainer>
  );
}

function LevelSelect({
  label,
  value,
  onChange,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <label className="space-y-2">
      <span className={ui.label}>{label}</span>
      <select
        value={value}
        onChange={(event) => onChange(event.target.value)}
        className={ui.input}
      >
        <option value="">Keep current</option>
        <option value="low">Low</option>
        <option value="medium">Medium</option>
        <option value="high">High</option>
      </select>
    </label>
  );
}

function ResultBox({
  label,
  value,
  detail,
  highlight = false,
}: {
  label: string;
  value: number | null;
  detail: string | null;
  highlight?: boolean;
}) {
  return (
    <div
      className={`rounded-lg border p-4 ${
        highlight
          ? "border-cyan-400/20 bg-cyan-400/[0.04]"
          : "border-slate-800 bg-[#080e17]"
      }`}
    >
      <div className={ui.label}>{label}</div>
      <div
        className={`mt-3 text-2xl font-semibold ${
          highlight ? "text-cyan-300" : "text-white"
        }`}
      >
        {value ?? "—"}
      </div>
      <div className="mt-1 text-[10px] uppercase tracking-[0.12em] text-slate-500">
        {detail || "—"}
      </div>
    </div>
  );
}
