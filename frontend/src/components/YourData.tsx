import { useState } from "react";
import { ShieldOff, Trash2 } from "lucide-react";

import ConfirmDialog from "./ConfirmDialog";
import { deleteEverything } from "../api/deletion";

/** Engine Health: what ASTRA keeps, and deleting all of it. */
export default function YourData() {
  const [open, setOpen] = useState(false);
  const [done, setDone] = useState<string | null>(null);

  return (
    <section className="mt-6 rounded-xl border border-slate-800 bg-surface">
      {open && (
        <ConfirmDialog
          title="Delete everything?"
          typeToConfirm="DELETE ALL"
          onClose={() => setOpen(false)}
          choices={[
            {
              label: "Delete all my data",
              danger: true,
              onChoose: async () => {
                const { deleted } = await deleteEverything();
                setDone(
                  `Deleted ${deleted.findings} findings, ${deleted.uploads} uploaded reports (${deleted.files} files), ${deleted.products} products and ${deleted.assets} asset records.`,
                );
              },
            },
          ]}
        >
          <p>
            Every finding, every uploaded report and its stored file, every product journey, the asset inventory, all
            decisions, plans and history will be permanently removed. Sign-in accounts stay. This cannot be undone.
          </p>
        </ConfirmDialog>
      )}
      <div className="flex flex-col gap-4 px-6 py-5 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex items-center gap-2 text-[10.5px] font-semibold uppercase tracking-[0.2em] text-slate-500">
            <ShieldOff size={13} />
            Your data
          </div>
          <h2 className="mt-2 text-lg font-medium text-white">Delete what you have put into ASTRA</h2>
          <p className="mt-1 max-w-2xl text-xs leading-5 text-slate-500">
            You can delete a single finding (on its page), a single uploaded report (in the upload register under Add
            Findings), a product's journey (on Software Journey), or everything at once here.
          </p>
          {done && <p className="mt-2 text-xs text-emerald-300">{done}</p>}
        </div>
        <button
          onClick={() => setOpen(true)}
          className="flex shrink-0 items-center gap-2 rounded-lg border border-red-400/30 bg-red-400/[0.06] px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.14em] text-red-300 transition hover:bg-red-400/10"
        >
          <Trash2 size={13} />
          Delete everything
        </button>
      </div>
    </section>
  );
}
