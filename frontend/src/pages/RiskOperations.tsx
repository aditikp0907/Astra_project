import { useEffect, useState } from "react";
import {
  createAttackPath,
  createOrUpdateSLA,
  createRemediationAction,
  deleteAttackPath,
  getAttackPaths,
  getRemediationActions,
  getSLA,
  updateRemediationAction,
} from "../api/riskOperations";
import type {
  AttackPath,
  RemediationAction,
  SLARecord,
} from "../api/riskOperations";

interface RiskOperationsProps {
  findingId: string;
}

export default function RiskOperations({
  findingId,
}: RiskOperationsProps) {
  const [attackPaths, setAttackPaths] = useState<AttackPath[]>([]);
  const [remediations, setRemediations] = useState<RemediationAction[]>([]);
  const [sla, setSla] = useState<SLARecord | null>(null);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [pathName, setPathName] = useState("");
  const [targetAsset, setTargetAsset] = useState("");
  const [attackStage, setAttackStage] = useState("");
  const [techniqueId, setTechniqueId] = useState("");

  const [actionTitle, setActionTitle] = useState("");
  const [actionDescription, setActionDescription] = useState("");
  const [owner, setOwner] = useState("");

  const [slaDays, setSlaDays] = useState(7);

  async function loadData() {
    setLoading(true);
    setError("");

    try {
      const [paths, actions, currentSla] = await Promise.all([
        getAttackPaths(findingId),
        getRemediationActions(findingId),
        getSLA(findingId),
      ]);

      setAttackPaths(paths);
      setRemediations(actions);
      setSla(currentSla);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to load risk operations.",
      );
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadData();
  }, [findingId]);

  async function handleAddAttackPath() {
    if (!pathName.trim()) {
      setError("Attack path name is required.");
      return;
    }

    try {
      setError("");

      const created = await createAttackPath({
        finding_id: findingId,
        path_name: pathName.trim(),
        target_asset: targetAsset.trim() || undefined,
        attack_stage: attackStage.trim() || undefined,
        technique_id: techniqueId.trim() || undefined,
      });

      setAttackPaths((current) => [...current, created]);
      setPathName("");
      setTargetAsset("");
      setAttackStage("");
      setTechniqueId("");
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to create attack path.",
      );
    }
  }

  async function handleDeleteAttackPath(pathId: number) {
    try {
      setError("");
      await deleteAttackPath(pathId);
      setAttackPaths((current) =>
        current.filter((path) => path.id !== pathId),
      );
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to delete attack path.",
      );
    }
  }

  async function handleAddRemediation() {
    if (!actionTitle.trim()) {
      setError("Remediation title is required.");
      return;
    }

    try {
      setError("");

      const created = await createRemediationAction({
        finding_id: findingId,
        action_title: actionTitle.trim(),
        action_description: actionDescription.trim() || undefined,
        owner: owner.trim() || undefined,
      });

      setRemediations((current) => [...current, created]);
      setActionTitle("");
      setActionDescription("");
      setOwner("");
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to create remediation action.",
      );
    }
  }

  async function handleCompleteRemediation(actionId: number) {
    try {
      setError("");

      const updated = await updateRemediationAction(actionId, {
        status: "completed",
      });

      setRemediations((current) =>
        current.map((action) =>
          action.id === actionId ? updated : action,
        ),
      );
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to update remediation action.",
      );
    }
  }

  async function handleCreateSLA() {
    try {
      setError("");

      const created = await createOrUpdateSLA({
        finding_id: findingId,
        priority: "ASTRA",
        sla_days: slaDays,
      });

      setSla(created);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to create SLA.",
      );
    }
  }

  if (loading) {
    return (
      <section className="rounded-xl border border-slate-800 bg-[#0a1019] p-5">
        <p className="text-sm text-slate-400">
          Loading risk operations...
        </p>
      </section>
    );
  }

  return (
    <section className="space-y-4">
      <div className="rounded-xl border border-slate-800 bg-[#0a1019] p-5">
        <h3 className="text-sm font-semibold text-white">
          Attack Path
        </h3>

        <p className="mt-1 text-xs text-slate-500">
          Describe how this vulnerability could lead toward another asset.
        </p>

        {error && (
          <div className="mt-3 rounded-lg border border-red-900/60 bg-red-950/20 px-3 py-2 text-xs text-red-300">
            {error}
          </div>
        )}

        <div className="mt-4 grid gap-3 md:grid-cols-2">
          <input
            value={pathName}
            onChange={(event) => setPathName(event.target.value)}
            placeholder="Path name"
            className="rounded-lg border border-slate-800 bg-[#080e17] px-3 py-2 text-sm text-white outline-none"
          />

          <input
            value={targetAsset}
            onChange={(event) => setTargetAsset(event.target.value)}
            placeholder="Target asset"
            className="rounded-lg border border-slate-800 bg-[#080e17] px-3 py-2 text-sm text-white outline-none"
          />

          <input
            value={attackStage}
            onChange={(event) => setAttackStage(event.target.value)}
            placeholder="Attack stage"
            className="rounded-lg border border-slate-800 bg-[#080e17] px-3 py-2 text-sm text-white outline-none"
          />

          <input
            value={techniqueId}
            onChange={(event) => setTechniqueId(event.target.value)}
            placeholder="MITRE technique ID"
            className="rounded-lg border border-slate-800 bg-[#080e17] px-3 py-2 text-sm text-white outline-none"
          />
        </div>

        <button
          type="button"
          onClick={() => void handleAddAttackPath()}
          className="mt-3 rounded-lg border border-slate-700 px-4 py-2 text-xs font-medium text-slate-200 hover:bg-white/[0.04]"
        >
          Add Attack Path
        </button>

        <div className="mt-4 space-y-2">
          {attackPaths.length === 0 ? (
            <p className="text-xs text-slate-500">
              No attack paths recorded.
            </p>
          ) : (
            attackPaths.map((path) => (
              <div
                key={path.id}
                className="flex items-center justify-between rounded-lg border border-slate-800 bg-[#080e17] p-3"
              >
                <div>
                  <p className="text-sm text-white">
                    {path.path_name}
                  </p>
                  <p className="mt-1 text-xs text-slate-500">
                    {path.attack_stage || "Stage not specified"}
                    {" · "}
                    {path.target_asset || "Target not specified"}
                    {path.technique_id
                      ? ` · ${path.technique_id}`
                      : ""}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() =>
                    void handleDeleteAttackPath(path.id)
                  }
                  className="text-xs text-red-400 hover:text-red-300"
                >
                  Delete
                </button>
              </div>
            ))
          )}
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-[#0a1019] p-5">
        <h3 className="text-sm font-semibold text-white">
          Remediation Center
        </h3>

        <div className="mt-4 grid gap-3">
          <input
            value={actionTitle}
            onChange={(event) => setActionTitle(event.target.value)}
            placeholder="Remediation action"
            className="rounded-lg border border-slate-800 bg-[#080e17] px-3 py-2 text-sm text-white outline-none"
          />

          <textarea
            value={actionDescription}
            onChange={(event) =>
              setActionDescription(event.target.value)
            }
            placeholder="Description"
            rows={3}
            className="rounded-lg border border-slate-800 bg-[#080e17] px-3 py-2 text-sm text-white outline-none"
          />

          <input
            value={owner}
            onChange={(event) => setOwner(event.target.value)}
            placeholder="Owner"
            className="rounded-lg border border-slate-800 bg-[#080e17] px-3 py-2 text-sm text-white outline-none"
          />
        </div>

        <button
          type="button"
          onClick={() => void handleAddRemediation()}
          className="mt-3 rounded-lg border border-slate-700 px-4 py-2 text-xs font-medium text-slate-200 hover:bg-white/[0.04]"
        >
          Add Remediation
        </button>

        <div className="mt-4 space-y-2">
          {remediations.length === 0 ? (
            <p className="text-xs text-slate-500">
              No remediation actions recorded.
            </p>
          ) : (
            remediations.map((action) => (
              <div
                key={action.id}
                className="flex items-center justify-between rounded-lg border border-slate-800 bg-[#080e17] p-3"
              >
                <div>
                  <p className="text-sm text-white">
                    {action.action_title}
                  </p>
                  <p className="mt-1 text-xs text-slate-500">
                    {action.owner || "Unassigned"}
                    {" · "}
                    {action.status}
                  </p>
                </div>

                {action.status !== "completed" && (
                  <button
                    type="button"
                    onClick={() =>
                      void handleCompleteRemediation(action.id)
                    }
                    className="text-xs text-emerald-400 hover:text-emerald-300"
                  >
                    Complete
                  </button>
                )}
              </div>
            ))
          )}
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-[#0a1019] p-5">
        <h3 className="text-sm font-semibold text-white">
          SLA / Due Date
        </h3>

        <div className="mt-4 flex flex-wrap items-center gap-3">
          <input
            type="number"
            min={1}
            value={slaDays}
            onChange={(event) =>
              setSlaDays(Number(event.target.value))
            }
            className="w-24 rounded-lg border border-slate-800 bg-[#080e17] px-3 py-2 text-sm text-white outline-none"
          />

          <span className="text-xs text-slate-500">
            days
          </span>

          <button
            type="button"
            onClick={() => void handleCreateSLA()}
            className="rounded-lg border border-slate-700 px-4 py-2 text-xs font-medium text-slate-200 hover:bg-white/[0.04]"
          >
            Set SLA
          </button>
        </div>

        {sla && (
          <div className="mt-4 rounded-lg border border-slate-800 bg-[#080e17] p-3">
            <p className="text-sm text-white">
              Due: {new Date(sla.due_date).toLocaleDateString()}
            </p>
            <p className="mt-1 text-xs text-slate-500">
              {sla.status}
              {sla.overdue ? " · OVERDUE" : ""}
            </p>
          </div>
        )}
      </div>
    </section>
  );
}

