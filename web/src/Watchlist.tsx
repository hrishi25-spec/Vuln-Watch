import { useRef, useState } from "react";
import type { FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  createAsset,
  deleteAsset,
  errorMessage,
  listAssets,
  updateAsset,
} from "./api";
import type { Asset, Ecosystem, NewAssetInput } from "./api";
import { formatDate } from "./format";
import { EcosystemBadge, ErrorBanner, LoadingState } from "./ui";

const ECOSYSTEMS: Ecosystem[] = ["PyPI", "npm", "crates.io", "Go"];

interface AssetFormState {
  name: string;
  ecosystem: Ecosystem;
  version: string;
  notes: string;
}

/** VW-15: capture edit target at submit time so late callbacks check currency. */
interface SaveVariables {
  targetId: number | null;
  input: NewAssetInput;
}

const EMPTY_FORM: AssetFormState = {
  name: "",
  ecosystem: "npm",
  version: "",
  notes: "",
};

export function WatchlistView({
  onViewAsset,
}: {
  onViewAsset: (asset: Asset) => void;
}) {
  const queryClient = useQueryClient();
  const assetsQuery = useQuery({
    queryKey: ["assets"],
    queryFn: ({ signal }) => listAssets(signal),
  });

  const [form, setForm] = useState<AssetFormState>(EMPTY_FORM);
  const [editingId, setEditingIdState] = useState<number | null>(null);
  const editingIdRef = useRef<number | null>(null);
  function changeEditingId(id: number | null) {
    editingIdRef.current = id;
    setEditingIdState(id);
  }
  const [confirmDeleteId, setConfirmDeleteId] = useState<number | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  function invalidateLists() {
    void queryClient.invalidateQueries({ queryKey: ["assets"] });
    void queryClient.invalidateQueries({ queryKey: ["matches"] });
  }

  const saveMutation = useMutation({
    mutationFn: ({ targetId, input }: SaveVariables) =>
      targetId === null ? createAsset(input) : updateAsset(targetId, input),
    onSuccess: (_data, variables) => {
      invalidateLists();
      // VW-15: only reset form if still editing the same asset.
      if (variables.targetId === editingIdRef.current) {
        setForm(EMPTY_FORM);
        changeEditingId(null);
      }
      setFormError(null);
    },
    onError: (err) => setFormError(errorMessage(err)),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: number) => deleteAsset(id),
    onSuccess: (_data, deletedId) => {
      invalidateLists();
      setConfirmDeleteId(null);
      if (editingIdRef.current === deletedId) {
        setForm(EMPTY_FORM);
        changeEditingId(null);
      }
    },
    onError: (err) => {
      setConfirmDeleteId(null);
      setDeleteError(errorMessage(err));
    },
  });

  // VW-15: gate form and row actions while a save or delete is in flight.
  const formBusy = saveMutation.isPending || deleteMutation.isPending;

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setFormError(null);
    saveMutation.mutate({ targetId: editingId, input: form });
  }

  function beginEdit(asset: Asset) {
    setConfirmDeleteId(null);
    changeEditingId(asset.id);
    setForm({
      name: asset.name,
      ecosystem: asset.ecosystem,
      version: asset.version,
      notes: asset.notes,
    });
    setFormError(null);
    document.getElementById("asset-name")?.focus();
  }

  function cancelEdit() {
    changeEditingId(null);
    setForm(EMPTY_FORM);
    setFormError(null);
  }

  function confirmDelete(asset: Asset) {
    setDeleteError(null);
    deleteMutation.mutate(asset.id);
  }

  const assets = assetsQuery.data;

  return (
    <section className="space-y-5">
      <div>
        <div className="flex items-center gap-2.5">
          <h2 className="text-xl font-semibold tracking-tight text-slate-900">
            Watchlist
          </h2>
          {assets !== undefined && (
            <span className="rounded-full border border-slate-200 bg-white px-2.5 py-0.5 font-mono text-xs font-medium tabular-nums text-slate-600 shadow-2xs">
              {assets.length} {assets.length === 1 ? "asset" : "assets"}
            </span>
          )}
        </div>
        <p className="mt-0.5 text-sm text-slate-500">
          Software dependencies monitored against OSV.dev and CISA KEV.
        </p>
      </div>

      {deleteError !== null && <ErrorBanner message={deleteError} />}

      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_360px] lg:items-start">
        <div className="space-y-4">
          {assetsQuery.isLoading && <LoadingState label="Loading watched assets…" />}

          {assetsQuery.isError && (
            <ErrorBanner
              message={`Couldn't load assets: ${errorMessage(assetsQuery.error)}`}
              onRetry={() => void assetsQuery.refetch()}
            />
          )}

          {!assetsQuery.isLoading && !assetsQuery.isError && assets !== undefined && (
            assets.length === 0 ? (
              <div className="rounded-xl border border-slate-200 bg-white px-6 py-12 text-center shadow-xs">
                <h3 className="text-sm font-semibold text-slate-900">
                  Your watchlist is empty
                </h3>
                <p className="mt-1 text-sm text-slate-500">
                  Add your first package and exact version using the form to start
                  tracking advisories.
                </p>
              </div>
            ) : (
              <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-xs">
                {/* Desktop table */}
                <div className="hidden overflow-x-auto md:block">
                  <table className="w-full border-collapse text-left text-sm">
                    <thead>
                      <tr className="border-b border-slate-200 bg-slate-50/90 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                        <th scope="col" className="py-3 pl-4 pr-4">
                          Package
                        </th>
                        <th scope="col" className="py-3 pr-4">
                          Ecosystem
                        </th>
                        <th scope="col" className="py-3 pr-4">
                          Version
                        </th>
                        <th scope="col" className="py-3 pr-4">
                          Notes
                        </th>
                        <th scope="col" className="py-3 pr-4">
                          Added
                        </th>
                        <th scope="col" className="py-3 pr-4 text-right">
                          Actions
                        </th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200/80">
                      {assets.map((asset) => {
                        const isConfirming = confirmDeleteId === asset.id;
                        const isEditing = editingId === asset.id;
                        return (
                          <tr
                            key={asset.id}
                            className={`transition-colors ${
                              isConfirming
                                ? "bg-red-50/70"
                                : isEditing
                                  ? "bg-blue-50/60"
                                  : "hover:bg-slate-50/70"
                            }`}
                          >
                            <td className="py-3.5 pl-4 pr-4 font-semibold text-slate-900">
                              <button
                                type="button"
                                disabled={formBusy}
                                onClick={() => onViewAsset(asset)}
                                className="text-left text-slate-900 transition-colors hover:text-blue-700 hover:underline disabled:opacity-50"
                              >
                                {asset.name}
                              </button>
                            </td>
                            <td className="whitespace-nowrap py-3.5 pr-4">
                              <EcosystemBadge ecosystem={asset.ecosystem} />
                            </td>
                            <td className="whitespace-nowrap py-3.5 pr-4">
                              <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-xs text-slate-800">
                                {asset.version}
                              </span>
                            </td>
                            <td className="max-w-xs py-3.5 pr-4 text-xs text-slate-600">
                              {asset.notes ? (
                                <span className="line-clamp-2">{asset.notes}</span>
                              ) : (
                                <span className="text-slate-400">—</span>
                              )}
                            </td>
                            <td className="whitespace-nowrap py-3.5 pr-4 font-mono text-xs tabular-nums text-slate-500">
                              {formatDate(asset.created_at)}
                            </td>
                            <td className="whitespace-nowrap py-3.5 pr-4 text-right">
                              {isConfirming ? (
                                <div className="inline-flex items-center gap-1.5">
                                  <span className="mr-1 text-xs font-medium text-red-800">
                                    Remove?
                                  </span>
                                  <button
                                    type="button"
                                    disabled={formBusy}
                                    aria-label={`Confirm delete ${asset.name}`}
                                    onClick={() => confirmDelete(asset)}
                                    className="rounded-md bg-red-700 px-2.5 py-1 text-xs font-medium text-white transition-colors hover:bg-red-800 disabled:opacity-50"
                                  >
                                    {deleteMutation.isPending ? "Removing…" : "Delete"}
                                  </button>
                                  <button
                                    type="button"
                                    disabled={formBusy}
                                    onClick={() => setConfirmDeleteId(null)}
                                    className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                                  >
                                    Cancel
                                  </button>
                                </div>
                              ) : (
                                <div className="inline-flex items-center gap-1.5">
                                  <button
                                    type="button"
                                    disabled={formBusy}
                                    aria-label={`Details for ${asset.name}`}
                                    onClick={() => onViewAsset(asset)}
                                    className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 shadow-2xs transition-colors hover:bg-slate-50 disabled:opacity-50"
                                  >
                                    Details
                                  </button>
                                  <button
                                    type="button"
                                    disabled={formBusy}
                                    aria-label={`Edit ${asset.name}`}
                                    onClick={() => beginEdit(asset)}
                                    className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 shadow-2xs transition-colors hover:bg-slate-50 disabled:opacity-50"
                                  >
                                    Edit
                                  </button>
                                  <button
                                    type="button"
                                    disabled={formBusy}
                                    aria-label={`Delete ${asset.name}`}
                                    onClick={() => setConfirmDeleteId(asset.id)}
                                    className="rounded-md border border-red-200 bg-white px-2.5 py-1 text-xs font-medium text-red-700 shadow-2xs transition-colors hover:border-red-300 hover:bg-red-50 disabled:opacity-50"
                                  >
                                    Delete
                                  </button>
                                </div>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>

                {/* Mobile cards */}
                <div className="divide-y divide-slate-200 md:hidden">
                  {assets.map((asset) => {
                    const isConfirming = confirmDeleteId === asset.id;
                    return (
                      <article
                        key={asset.id}
                        className={`space-y-3 p-4 ${isConfirming ? "bg-red-50/70" : ""}`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              disabled={formBusy}
                              onClick={() => onViewAsset(asset)}
                              className="text-base font-semibold text-slate-900 hover:text-blue-700 hover:underline"
                            >
                              {asset.name}
                            </button>
                            <EcosystemBadge ecosystem={asset.ecosystem} />
                            <span className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-xs text-slate-800">
                              {asset.version}
                            </span>
                          </div>
                          <span className="font-mono text-xs tabular-nums text-slate-500">
                            {formatDate(asset.created_at)}
                          </span>
                        </div>

                        {asset.notes && (
                          <p className="text-xs leading-relaxed text-slate-600">
                            {asset.notes}
                          </p>
                        )}

                        {isConfirming ? (
                          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-red-200 bg-white p-2.5">
                            <span className="text-xs font-medium text-red-800">
                              Remove asset and its matches?
                            </span>
                            <div className="flex gap-1.5">
                              <button
                                type="button"
                                disabled={formBusy}
                                aria-label={`Confirm delete ${asset.name}`}
                                onClick={() => confirmDelete(asset)}
                                className="rounded-md bg-red-700 px-2.5 py-1 text-xs font-medium text-white"
                              >
                                Delete
                              </button>
                              <button
                                type="button"
                                disabled={formBusy}
                                onClick={() => setConfirmDeleteId(null)}
                                className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700"
                              >
                                Cancel
                              </button>
                            </div>
                          </div>
                        ) : (
                          <div className="flex flex-wrap gap-1.5">
                            <button
                              type="button"
                              disabled={formBusy}
                              aria-label={`Details for ${asset.name}`}
                              onClick={() => onViewAsset(asset)}
                              className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700"
                            >
                              Details
                            </button>
                            <button
                              type="button"
                              disabled={formBusy}
                              aria-label={`Edit ${asset.name}`}
                              onClick={() => beginEdit(asset)}
                              className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700"
                            >
                              Edit
                            </button>
                            <button
                              type="button"
                              disabled={formBusy}
                              aria-label={`Delete ${asset.name}`}
                              onClick={() => setConfirmDeleteId(asset.id)}
                              className="rounded-md border border-red-200 bg-white px-2.5 py-1 text-xs font-medium text-red-700"
                            >
                              Delete
                            </button>
                          </div>
                        )}
                      </article>
                    );
                  })}
                </div>
              </div>
            )
          )}
        </div>

        <form
          onSubmit={handleSubmit}
          className={`space-y-4 rounded-xl border bg-white p-5 shadow-xs lg:sticky lg:top-6 ${
            editingId !== null
              ? "border-blue-300 ring-1 ring-blue-100"
              : "border-slate-200"
          }`}
        >
          <div className="flex items-center justify-between gap-2 border-b border-slate-100 pb-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                {editingId === null ? "Add watched asset" : "Edit asset"}
              </h3>
              <p className="mt-0.5 text-xs text-slate-500">
                {editingId === null
                  ? "Track an exact package release for CVEs."
                  : "Update package coordinates or notes."}
              </p>
            </div>
            {editingId !== null && (
              <span className="rounded-full bg-blue-50 px-2.5 py-0.5 text-[11px] font-semibold text-blue-800">
                Editing
              </span>
            )}
          </div>

          {formError !== null && (
            <p
              role="alert"
              className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs font-medium text-red-800"
            >
              {formError}
            </p>
          )}

          <div>
            <label
              htmlFor="asset-name"
              className="block text-xs font-semibold text-slate-700"
            >
              Package name
            </label>
            <input
              id="asset-name"
              disabled={formBusy}
              className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-2xs placeholder:text-slate-400 hover:border-slate-400 disabled:opacity-50"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              placeholder="lodash"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="asset-ecosystem"
                className="block text-xs font-semibold text-slate-700"
              >
                Ecosystem
              </label>
              <select
                id="asset-ecosystem"
                disabled={formBusy}
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-2xs hover:border-slate-400 disabled:opacity-50"
                value={form.ecosystem}
                onChange={(e) =>
                  setForm({ ...form, ecosystem: e.target.value as Ecosystem })
                }
              >
                {ECOSYSTEMS.map((eco) => (
                  <option key={eco} value={eco}>
                    {eco}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="asset-version"
                className="block text-xs font-semibold text-slate-700"
              >
                Version (exact)
              </label>
              <input
                id="asset-version"
                disabled={formBusy}
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 shadow-2xs placeholder:text-slate-400 hover:border-slate-400 disabled:opacity-50"
                value={form.version}
                onChange={(e) => setForm({ ...form, version: e.target.value })}
                placeholder="4.17.20"
              />
            </div>
          </div>

          <p className="-mt-2 text-[11px] text-slate-500">
            Exact pinned release only (no <code className="font-mono">&gt;=</code>{" "}
            or <code className="font-mono">^</code> ranges).
          </p>

          <div>
            <label
              htmlFor="asset-notes"
              className="block text-xs font-semibold text-slate-700"
            >
              Notes <span className="font-normal text-slate-400">(optional)</span>
            </label>
            <textarea
              id="asset-notes"
              disabled={formBusy}
              rows={3}
              placeholder="Service owner, environment, or upgrade notes…"
              className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-2xs placeholder:text-slate-400 hover:border-slate-400 disabled:opacity-50"
              value={form.notes}
              onChange={(e) => setForm({ ...form, notes: e.target.value })}
            />
          </div>

          <div className="flex items-center gap-2 pt-1">
            <button
              type="submit"
              disabled={formBusy}
              className="flex-1 rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white shadow-xs transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {saveMutation.isPending
                ? "Saving…"
                : editingId === null
                  ? "Add asset"
                  : "Save changes"}
            </button>
            {editingId !== null && (
              <button
                type="button"
                disabled={formBusy}
                onClick={cancelEdit}
                className="rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 shadow-2xs transition-colors hover:bg-slate-50 disabled:opacity-50"
              >
                Cancel
              </button>
            )}
          </div>
        </form>
      </div>
    </section>
  );
}
