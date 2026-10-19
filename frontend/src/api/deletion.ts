import { apiRequest } from "../lib/api"

/** Fired after any deletion so every page reloads its data. */
export const DATA_CHANGED = "astra:data-changed"

/** detail: { documentId } when one upload was deleted, { all: true } after deleting everything. */
function changed<T>(result: T, detail: Record<string, unknown> = {}): T {
  window.dispatchEvent(new CustomEvent(DATA_CHANGED, { detail }))
  return result
}

export function deleteFinding(findingId: string) {
  return apiRequest<{ deleted: boolean; title: string | null }>(`/api/findings/${encodeURIComponent(findingId)}`, {
    method: "DELETE",
  }).then(changed)
}

export function deleteUpload(documentId: string, keepFindings: boolean) {
  return apiRequest<{ filename: string; deleted_findings: number; kept_findings: number }>(
    `/api/uploads/${encodeURIComponent(documentId)}?keep_findings=${keepFindings}`,
    { method: "DELETE" },
  ).then((result) => changed(result, { documentId }))
}

export function deleteProduct(productId: string) {
  return apiRequest<{ name: string }>(`/api/products/${encodeURIComponent(productId)}`, { method: "DELETE" }).then(changed)
}

export function deleteEverything() {
  return apiRequest<{ deleted: { findings: number; uploads: number; products: number; assets: number; files: number } }>(
    "/api/data/delete-all",
    { method: "POST", body: JSON.stringify({ confirm: "DELETE ALL" }) },
  ).then((result) => changed(result, { all: true }))
}
