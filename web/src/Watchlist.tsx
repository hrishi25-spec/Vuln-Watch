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

/**
 * The Watchlist view: assets table + add/edit form + delete.
 *
 * React ideas used here (beginner tour):
 * - A *component* is a function returning JSX (HTML-like markup).
 *   `WatchlistView` is the page, `AssetRow` below is a smaller piece.
 * - *Props* are how a parent passes values DOWN to a child:
 *   `<AssetRow asset={a} onEdit={...} />` — the child receives an
 *   object of props and must not mutate them.
 * - *State* (`useState`) is data a component remembers between
 *   renders. Changing state re-renders the component with new values.
 *   Form fields are *controlled*: input value = state, onChange writes state.
 * - There is deliberately NO `useEffect` for fetching: TanStack
 *   Query's `useQuery` hook owns the fetch/cache lifecycle. We read
 *   its result (`data` / `isLoading` / `isError`) and use mutations
 *   (`useMutation`) for writes, invalidating cached queries after.
 */

const ECOSYSTEMS: Ecosystem[] = ["PyPI", "npm", "crates.io", "Go"];

interface AssetFormState {
  name: string;
  ecosystem: Ecosystem;
  version: string;
  notes: string;
}

/** VW-15: the edit target captured at submit time, so a late onSuccess
 * can tell whether the form is still editing that same asset. */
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

  // Server-state query: cached by the query key ["assets"]. React
  // Query dedupes/refetches automatically; isLoading/isError describe it.
  const assetsQuery = useQuery({ queryKey: ["assets"], queryFn: listAssets });

  // UI state: what is typed in the form, and whether we are editing.
  const [form, setForm] = useState<AssetFormState>(EMPTY_FORM);
  const [editingId, setEditingIdState] = useState<number | null>(null);
  // Ref mirror of editingId, kept in sync by changeEditingId, so async
  // mutation callbacks can read the CURRENT edit target at settle time
  // rather than the render closure they were created in (VW-15).
  const editingIdRef = useRef<number | null>(null);
  function changeEditingId(id: number | null) {
    editingIdRef.current = id;
    setEditingIdState(id);
  }
  const [formError, setFormError] = useState<string | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  // After a successful write, tell React Query the cached lists are
  // stale and should be refetched (assets AND matches — deleting an
  // asset also removes its matches).
  function invalidateLists() {
    void queryClient.invalidateQueries({ queryKey: ["assets"] });
    void queryClient.invalidateQueries({ queryKey: ["matches"] });
  }

  const saveMutation = useMutation({
    mutationFn: ({ targetId, input }: SaveVariables) =>
      targetId === null ? createAsset(input) : updateAsset(targetId, input),
    onSuccess: (_data, variables) => {
      invalidateLists();
      // VW-15: only reset the form if it is still editing the asset this
      // save targeted — never wipe a newer edit begun in the meantime.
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
      if (editingIdRef.current === deletedId) {
        setForm(EMPTY_FORM);
        changeEditingId(null);
      }
    },
    onError: (err) => setDeleteError(errorMessage(err)),
  });

  // VW-15: while a save or delete is in flight, the form and the row
  // actions are gated so edits/deletes cannot retarget or race it.
  const formBusy = saveMutation.isPending || deleteMutation.isPending;

  function handleSubmit(event: FormEvent) {
    event.preventDefault(); // stop the browser's full-page form submission
    setFormError(null);
    saveMutation.mutate({ targetId: editingId, input: form });
  }

  function beginEdit(asset: Asset) {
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

  function handleDelete(asset: Asset) {
    const confirmed = window.confirm(
      `Delete ${asset.name} (${asset.ecosystem} ${asset.version})?\nIts matches will also be removed.`,
    );
    if (!confirmed) return;
    setDeleteError(null);
    deleteMutation.mutate(asset.id);
  }

  const assets = assetsQuery.data;

  return (
    <section className="space-y-6">
      <h2 className="text-xl font-semibold">Watchlist</h2>

      {assetsQuery.isLoading && <p role="status">Loading assets…</p>}

      {assetsQuery.isError && (
        <div role="alert" className="rounded border border-red-300 bg-red-50 p-3 text-red-800">
          <p>Couldn&apos;t load assets: {errorMessage(assetsQuery.error)}</p>
          <button
            type="button"
            className="mt-2 rounded border border-red-300 bg-white px-2 py-1 text-sm"
            onClick={() => void assetsQuery.refetch()}
          >
            Retry
          </button>
        </div>
      )}

      {deleteError !== null && (
        <div role="alert" className="rounded border border-red-300 bg-red-50 p-3 text-red-800">
          {deleteError}
        </div>
      )}

      {!assetsQuery.isLoading && !assetsQuery.isError && assets !== undefined && (
        <>
          {assets.length === 0 ? (
            <p className="text-neutral-600">No assets yet. Add your first one below.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b border-neutral-300">
                    <th scope="col" className="py-2 pr-4">Name</th>
                    <th scope="col" className="py-2 pr-4">Ecosystem</th>
                    <th scope="col" className="py-2 pr-4">Version</th>
                    <th scope="col" className="py-2 pr-4">Notes</th>
                    <th scope="col" className="py-2 pr-4">Added</th>
                    <th scope="col" className="py-2">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {assets.map((asset) => (
                    <AssetRow
                      key={asset.id}
                      asset={asset}
                      onEdit={beginEdit}
                      onDelete={handleDelete}
                      onSelect={onViewAsset}
                      actionsDisabled={formBusy}
                    />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      <form
        onSubmit={handleSubmit}
        className="max-w-xl space-y-3 rounded border border-neutral-300 p-4"
      >
        <h3 className="font-medium">
          {editingId === null ? "Add an asset" : "Edit asset"}
        </h3>

        {formError !== null && (
          <p role="alert" className="rounded border border-red-300 bg-red-50 p-2 text-red-800">
            {formError}
          </p>
        )}

        <div>
          <label htmlFor="asset-name" className="block text-sm font-medium">
            Package name
          </label>
          <input
            id="asset-name"
            disabled={formBusy}
            className="mt-1 w-full rounded border border-neutral-300 px-2 py-1 disabled:opacity-50"
            value={form.name}
            onChange={(e) => setForm({ ...form, name: e.target.value })}
            placeholder="lodash"
          />
        </div>

        <div>
          <label htmlFor="asset-ecosystem" className="block text-sm font-medium">
            Ecosystem
          </label>
          <select
            id="asset-ecosystem"
            disabled={formBusy}
            className="mt-1 w-full rounded border border-neutral-300 px-2 py-1 disabled:opacity-50"
            value={form.ecosystem}
            onChange={(e) =>
              // The only options are valid ecosystems, so this cast is safe.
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
          <label htmlFor="asset-version" className="block text-sm font-medium">
            Version (exact)
          </label>
          <input
            id="asset-version"
            disabled={formBusy}
            className="mt-1 w-full rounded border border-neutral-300 px-2 py-1 disabled:opacity-50"
            value={form.version}
            onChange={(e) => setForm({ ...form, version: e.target.value })}
            placeholder="4.17.20"
          />
        </div>

        <div>
          <label htmlFor="asset-notes" className="block text-sm font-medium">
            Notes (optional)
          </label>
          <textarea
            id="asset-notes"
            disabled={formBusy}
            rows={2}
            className="mt-1 w-full rounded border border-neutral-300 px-2 py-1 disabled:opacity-50"
            value={form.notes}
            onChange={(e) => setForm({ ...form, notes: e.target.value })}
          />
        </div>

        <div className="flex gap-2">
          <button
            type="submit"
            disabled={formBusy}
            className="rounded bg-neutral-900 px-3 py-1.5 text-white disabled:opacity-50"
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
              className="rounded border border-neutral-300 px-3 py-1.5 disabled:opacity-50"
            >
              Cancel
            </button>
          )}
        </div>
      </form>
    </section>
  );
}

/**
 * One table row. Props are read-only values/callbacks passed from
 * the parent: the asset to show, and what to do on Edit/Delete.
 * (All text is rendered as plain React text — never raw HTML.)
 */
function AssetRow({
  asset,
  onEdit,
  onDelete,
  onSelect,
  actionsDisabled,
}: {
  asset: Asset;
  onEdit: (asset: Asset) => void;
  onDelete: (asset: Asset) => void;
  onSelect: (asset: Asset) => void;
  // VW-15: all row actions gate on save/delete pending, not just Delete.
  actionsDisabled: boolean;
}) {
  return (
    <tr className="border-b border-neutral-200">
      <td className="py-2 pr-4 font-medium">{asset.name}</td>
      <td className="py-2 pr-4">{asset.ecosystem}</td>
      <td className="py-2 pr-4">{asset.version}</td>
      <td className="py-2 pr-4 text-neutral-600">{asset.notes}</td>
      <td className="py-2 pr-4">{formatDate(asset.created_at)}</td>
      <td className="py-2">
        <div className="flex gap-2">
          <button
            type="button"
            disabled={actionsDisabled}
            aria-label={`Details for ${asset.name}`}
            className="rounded border border-neutral-300 px-2 py-1 text-sm disabled:opacity-50"
            onClick={() => onSelect(asset)}
          >
            Details
          </button>
          <button
            type="button"
            disabled={actionsDisabled}
            aria-label={`Edit ${asset.name}`}
            className="rounded border border-neutral-300 px-2 py-1 text-sm disabled:opacity-50"
            onClick={() => onEdit(asset)}
          >
            Edit
          </button>
          <button
            type="button"
            className="rounded border border-red-300 px-2 py-1 text-sm text-red-700 disabled:opacity-50"
            disabled={actionsDisabled}
            aria-label={`Delete ${asset.name}`}
            onClick={() => onDelete(asset)}
          >
            Delete
          </button>
        </div>
      </td>
    </tr>
  );
}
