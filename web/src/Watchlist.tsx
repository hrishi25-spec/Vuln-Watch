import { useEffect, useRef, useState } from "react";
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
import { formatDate, truncateMiddle } from "./format";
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

/** Per-row action buttons, shared by the desktop table and the mobile
 *  cards (F-09: one implementation, so labels/disabled/pending text
 *  can't drift between layouts). Renders only the buttons; callers
 *  own the surrounding wrapper (inline group vs panel). */
function AssetRowActions({
  asset,
  formBusy,
  confirming,
  deletePending,
  onView,
  onEdit,
  onRequestDelete,
  onConfirmDelete,
  onCancelDelete,
}: {
  asset: Asset;
  formBusy: boolean;
  confirming: boolean;
  deletePending: boolean;
  onView: () => void;
  onEdit: () => void;
  onRequestDelete: () => void;
  onConfirmDelete: () => void;
  onCancelDelete: () => void;
}) {
  const secondaryClass =
    "rounded-md border border-border bg-surface px-2.5 py-1 text-xs font-medium text-muted transition-colors hover:bg-subtle disabled:opacity-50";
  if (confirming) {
    return (
      <>
        <button
          type="button"
          disabled={formBusy}
          aria-label={`Confirm delete ${asset.name}`}
          onClick={onConfirmDelete}
          className="rounded-md bg-danger-solid px-2.5 py-1 text-xs font-medium text-white transition-colors hover:bg-danger-solid disabled:opacity-50"
        >
          {deletePending ? "Removing…" : "Delete"}
        </button>
        <button
          type="button"
          disabled={formBusy}
          onClick={onCancelDelete}
          className={secondaryClass}
        >
          Cancel
        </button>
      </>
    );
  }
  return (
    <>
      <button
        type="button"
        disabled={formBusy}
        aria-label={`Details for ${asset.name}`}
        onClick={onView}
        className={secondaryClass}
      >
        Details
      </button>
      <button
        type="button"
        disabled={formBusy}
        aria-label={`Edit ${asset.name}`}
        onClick={onEdit}
        className={secondaryClass}
      >
        Edit
      </button>
      <button
        type="button"
        disabled={formBusy}
        aria-label={`Delete ${asset.name}`}
        onClick={onRequestDelete}
        className="rounded-md border border-danger-border bg-surface px-2.5 py-1 text-xs font-medium text-danger transition-colors hover:border-danger-border hover:bg-danger-bg disabled:opacity-50"
      >
        Delete
      </button>
    </>
  );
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
  const nameInputRef = useRef<HTMLInputElement>(null);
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
    nameInputRef.current?.focus();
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

  // F-09: if the asset being edited disappears (deleted in another
  // tab), abandon the edit instead of letting Save 404.
  useEffect(() => {
    if (
      editingId !== null &&
      assets !== undefined &&
      !assets.some((a) => a.id === editingId)
    ) {
      changeEditingId(null);
      setForm(EMPTY_FORM);
      setFormError(null);
    }
  }, [assets, editingId]);

  return (
    <section className="space-y-5">
      <div>
        <div className="flex items-center gap-2.5">
          <h2 className="text-xl font-semibold tracking-tight text-ink">
            Watchlist
          </h2>
          {assets !== undefined && (
            <span className="rounded border border-border bg-surface px-2 py-0.5 text-xs font-medium tabular-nums text-muted">
              {assets.length} {assets.length === 1 ? "asset" : "assets"}
            </span>
          )}
        </div>
        <p className="mt-0.5 text-sm text-muted">
          Software dependencies monitored against OSV.dev and CISA KEV.
        </p>
      </div>

      {deleteError !== null && (
        <ErrorBanner message={deleteError} onDismiss={() => setDeleteError(null)} />
      )}

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_360px] xl:items-start">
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
              <div className="rounded-lg border border-border bg-surface px-6 py-12 text-center">
                <h3 className="text-sm font-semibold text-ink">
                  Your watchlist is empty
                </h3>
                <p className="mt-1 text-sm text-muted">
                  Add your first package and exact version using the form to start
                  tracking advisories.
                </p>
              </div>
            ) : (
              <div className="overflow-hidden rounded-lg border border-border bg-surface">
                {/* Desktop table */}
                <div className="hidden overflow-x-auto lg:block">
                  <table className="w-full border-collapse text-left text-sm">
                    <thead>
                      <tr className="border-b border-border bg-subtle text-[11px] font-semibold uppercase tracking-wider text-muted">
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
                    <tbody className="divide-y divide-border">
                      {assets.map((asset) => {
                        const isConfirming = confirmDeleteId === asset.id;
                        const isEditing = editingId === asset.id;
                        return (
                          <tr
                            key={asset.id}
                            className={`transition-colors ${
                              isConfirming
                                ? "bg-danger-bg"
                                : isEditing
                                  ? "bg-accent-bg"
                                  : "hover:bg-subtle"
                            }`}
                          >
                            <td className="max-w-[240px] min-w-0 py-3.5 pl-4 pr-4 font-semibold text-ink">
                              <button
                                type="button"
                                disabled={formBusy}
                                title={asset.name}
                                onClick={() => onViewAsset(asset)}
                                className="block max-w-full truncate text-left text-ink transition-colors hover:text-accent hover:underline disabled:opacity-50"
                              >
                                {asset.name}
                              </button>
                            </td>
                            <td className="whitespace-nowrap py-3.5 pr-4">
                              <EcosystemBadge ecosystem={asset.ecosystem} />
                            </td>
                            <td className="whitespace-nowrap py-3.5 pr-4">
                              <span
                                className="rounded border border-border bg-subtle px-2 py-0.5 font-mono text-xs text-ink"
                                title={asset.version}
                              >
                                {truncateMiddle(asset.version)}
                              </span>
                            </td>
                            <td className="max-w-xs py-3.5 pr-4 text-xs text-muted">
                              {asset.notes ? (
                                <span className="line-clamp-2 [overflow-wrap:anywhere]">{asset.notes}</span>
                              ) : (
                                <span className="text-muted">—</span>
                              )}
                            </td>
                            <td className="whitespace-nowrap py-3.5 pr-4 text-xs tabular-nums text-muted">
                              {formatDate(asset.created_at)}
                            </td>
                            <td className="whitespace-nowrap py-3.5 pr-4 text-right">
                              {isConfirming ? (
                                <div className="inline-flex items-center gap-1.5">
                                  <span className="mr-1 text-xs font-medium text-danger">
                                    Remove?
                                  </span>
                                  <AssetRowActions
                                    asset={asset}
                                    formBusy={formBusy}
                                    confirming
                                    deletePending={deleteMutation.isPending}
                                    onView={() => onViewAsset(asset)}
                                    onEdit={() => beginEdit(asset)}
                                    onRequestDelete={() => setConfirmDeleteId(asset.id)}
                                    onConfirmDelete={() => confirmDelete(asset)}
                                    onCancelDelete={() => setConfirmDeleteId(null)}
                                  />
                                </div>
                              ) : (
                                <div className="inline-flex items-center gap-1.5">
                                  <AssetRowActions
                                    asset={asset}
                                    formBusy={formBusy}
                                    confirming={false}
                                    deletePending={deleteMutation.isPending}
                                    onView={() => onViewAsset(asset)}
                                    onEdit={() => beginEdit(asset)}
                                    onRequestDelete={() => setConfirmDeleteId(asset.id)}
                                    onConfirmDelete={() => confirmDelete(asset)}
                                    onCancelDelete={() => setConfirmDeleteId(null)}
                                  />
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
                <div className="divide-y divide-border lg:hidden">
                  {assets.map((asset) => {
                    const isConfirming = confirmDeleteId === asset.id;
                    const isEditing = editingId === asset.id;
                    return (
                      <article
                        key={asset.id}
                        className={`space-y-3 p-4 ${isConfirming ? "bg-danger-bg" : isEditing ? "bg-accent-bg" : ""}`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex min-w-0 flex-wrap items-center gap-2">
                            <button
                              type="button"
                              disabled={formBusy}
                              onClick={() => onViewAsset(asset)}
                              className="min-w-0 break-all text-left text-base font-semibold text-ink hover:text-accent hover:underline"
                            >
                              {asset.name}
                            </button>
                            <EcosystemBadge ecosystem={asset.ecosystem} />
                            <span
                              className="rounded border border-border bg-subtle px-1.5 py-0.5 font-mono text-xs text-ink"
                              title={asset.version}
                            >
                              {truncateMiddle(asset.version)}
                            </span>
                          </div>
                          <span className="shrink-0 text-xs tabular-nums text-muted">
                            {formatDate(asset.created_at)}
                          </span>
                        </div>

                        {asset.notes && (
                          <p className="text-xs leading-relaxed text-muted [overflow-wrap:anywhere]">
                            {asset.notes}
                          </p>
                        )}

                        {isConfirming ? (
                          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-danger-border bg-surface p-2.5">
                            <span className="text-xs font-medium text-danger">
                              Remove asset and its matches?
                            </span>
                            <div className="flex gap-1.5">
                              <AssetRowActions
                                asset={asset}
                                formBusy={formBusy}
                                confirming
                                deletePending={deleteMutation.isPending}
                                onView={() => onViewAsset(asset)}
                                onEdit={() => beginEdit(asset)}
                                onRequestDelete={() => setConfirmDeleteId(asset.id)}
                                onConfirmDelete={() => confirmDelete(asset)}
                                onCancelDelete={() => setConfirmDeleteId(null)}
                              />
                            </div>
                          </div>
                        ) : (
                          <div className="flex flex-wrap gap-1.5">
                            <AssetRowActions
                              asset={asset}
                              formBusy={formBusy}
                              confirming={false}
                              deletePending={deleteMutation.isPending}
                              onView={() => onViewAsset(asset)}
                              onEdit={() => beginEdit(asset)}
                              onRequestDelete={() => setConfirmDeleteId(asset.id)}
                              onConfirmDelete={() => confirmDelete(asset)}
                              onCancelDelete={() => setConfirmDeleteId(null)}
                            />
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
          className={`space-y-4 rounded-lg border bg-surface p-5 xl:sticky xl:top-[72px] ${
            editingId !== null ? "border-accent-solid" : "border-border"
          }`}
        >
          <div className="flex items-center justify-between gap-2 border-b border-border pb-3">
            <div>
              <h3 className="text-sm font-semibold text-ink">
                {editingId === null ? "Add watched asset" : "Edit asset"}
              </h3>
              <p className="mt-0.5 text-xs text-muted">
                {editingId === null
                  ? "Track an exact package release for CVEs."
                  : "Update package coordinates or notes."}
              </p>
            </div>
            {editingId !== null && (
              <span className="rounded border border-border bg-accent-bg px-2.5 py-0.5 text-[11px] font-semibold text-accent">
                Editing
              </span>
            )}
          </div>

          {formError !== null && (
            <p
              role="alert"
              className="rounded-lg border border-danger-border bg-danger-bg px-3 py-2 text-xs font-medium text-danger"
            >
              {formError}
            </p>
          )}

          <div>
            <label
              htmlFor="asset-name"
              className="block text-xs font-medium text-ink"
            >
              Package name
            </label>
            <input
              ref={nameInputRef}
              id="asset-name"
              disabled={formBusy}
              className="mt-1.5 w-full rounded-lg border border-border bg-surface px-3 py-2 text-sm text-ink placeholder:text-muted hover:border-border-strong disabled:opacity-50"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              placeholder="lodash"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="asset-ecosystem"
                className="block text-xs font-medium text-ink"
              >
                Ecosystem
              </label>
              <select
                id="asset-ecosystem"
                disabled={formBusy}
                className="mt-1.5 w-full rounded-lg border border-border bg-surface px-3 py-2 text-sm text-ink hover:border-border-strong disabled:opacity-50"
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
                className="block text-xs font-medium text-ink"
              >
                Version (exact)
              </label>
              <input
                id="asset-version"
                disabled={formBusy}
                className="mt-1.5 w-full rounded-lg border border-border bg-surface px-3 py-2 font-mono text-sm text-ink placeholder:text-muted hover:border-border-strong disabled:opacity-50"
                value={form.version}
                onChange={(e) => setForm({ ...form, version: e.target.value })}
                placeholder="4.17.20"
              />
            </div>
          </div>

          <p className="-mt-2 text-[11px] text-muted">
            Exact pinned release only (no <code className="font-mono">&gt;=</code>{" "}
            or <code className="font-mono">^</code> ranges).
          </p>

          <div>
            <label
              htmlFor="asset-notes"
              className="block text-xs font-medium text-ink"
            >
              Notes <span className="font-normal text-muted">(optional)</span>
            </label>
            <textarea
              id="asset-notes"
              disabled={formBusy}
              rows={3}
              placeholder="Service owner, environment, or upgrade notes…"
              className="mt-1.5 w-full rounded-lg border border-border bg-surface px-3 py-2 text-sm text-ink placeholder:text-muted hover:border-border-strong disabled:opacity-50"
              value={form.notes}
              onChange={(e) => setForm({ ...form, notes: e.target.value })}
            />
          </div>

          <div className="flex items-center gap-2 pt-1">
            <button
              type="submit"
              disabled={formBusy}
              className="flex-1 rounded-lg bg-accent-solid px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-accent-solid-hover disabled:cursor-not-allowed disabled:opacity-50"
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
                className="rounded-lg border border-border bg-surface px-3.5 py-2 text-sm font-medium text-muted transition-colors hover:bg-subtle disabled:opacity-50"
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
