import { useQuery } from "@tanstack/react-query";
import { errorMessage, listAssetMatches, listAssets } from "./api";
import { formatDate } from "./format";
import { MatchTable } from "./MatchTable";

/**
 * One asset's detail view. VW-14: only the asset ID arrives as a
 * prop — the asset's fields are read from the ["assets"] query
 * cache (refetched on mount), not from a click-time snapshot, so
 * edits/deletes made elsewhere are reflected instead of stale.
 * Active matches come from GET /api/assets/{id}/matches.
 *
 * The matches query key shares the ["matches", …] prefix with the
 * Dashboard, so the row-action mutation in MatchTable invalidates
 * this view's data too — same cache entry family, no extra wiring.
 */
export function AssetDetailView({
  assetId,
  onBack,
}: {
  assetId: number;
  onBack: () => void;
}) {
  const assetsQuery = useQuery({ queryKey: ["assets"], queryFn: listAssets });
  const asset = assetsQuery.data?.find((a) => a.id === assetId);

  const matchesQuery = useQuery({
    queryKey: ["matches", "asset", assetId],
    queryFn: () => listAssetMatches(assetId),
  });

  const matches = matchesQuery.data;

  return (
    <section className="space-y-4">
      <button
        type="button"
        onClick={onBack}
        className="rounded border border-neutral-300 px-3 py-1.5 text-sm"
      >
        ← Back to watchlist
      </button>

      {assetsQuery.isLoading && <p role="status">Loading asset…</p>}

      {assetsQuery.isError && (
        <div role="alert" className="rounded border border-red-300 bg-red-50 p-3 text-red-800">
          <p>Couldn&apos;t load asset: {errorMessage(assetsQuery.error)}</p>
          <button
            type="button"
            className="mt-2 rounded border border-red-300 bg-white px-2 py-1 text-sm"
            onClick={() => void assetsQuery.refetch()}
          >
            Retry
          </button>
        </div>
      )}

      {!assetsQuery.isLoading &&
        !assetsQuery.isError &&
        asset === undefined && (
          <p role="alert" className="text-red-800">
            This asset no longer exists (it may have been deleted in another tab).
          </p>
        )}

      {asset !== undefined && (
        <>
          <h2 className="text-xl font-semibold">{asset.name}</h2>
          <dl className="grid max-w-xl grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            <dt className="font-medium">Ecosystem</dt>
            <dd>{asset.ecosystem}</dd>
            <dt className="font-medium">Version</dt>
            <dd>{asset.version}</dd>
            <dt className="font-medium">Notes</dt>
            <dd>{asset.notes || "—"}</dd>
            <dt className="font-medium">Added</dt>
            <dd>{formatDate(asset.created_at)}</dd>
          </dl>

          <h3 className="font-medium">Active matches</h3>

          {matchesQuery.isLoading && <p role="status">Loading matches…</p>}

          {matchesQuery.isError && (
            <div role="alert" className="rounded border border-red-300 bg-red-50 p-3 text-red-800">
              <p>Couldn&apos;t load matches: {errorMessage(matchesQuery.error)}</p>
              <button
                type="button"
                className="mt-2 rounded border border-red-300 bg-white px-2 py-1 text-sm"
                onClick={() => void matchesQuery.refetch()}
              >
                Retry
              </button>
            </div>
          )}

          {!matchesQuery.isLoading &&
            !matchesQuery.isError &&
            matches !== undefined &&
            (matches.length === 0 ? (
              <p className="text-neutral-600">
                No active matches for this asset. Run <strong>Sync now</strong> on the Dashboard
                to check it (and the rest of the watchlist) again.
              </p>
            ) : (
              <MatchTable matches={matches} />
            ))}
        </>
      )}
    </section>
  );
}
