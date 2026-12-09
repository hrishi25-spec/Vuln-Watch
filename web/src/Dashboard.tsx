import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ApiError,
  errorMessage,
  listAssets,
  listMatches,
  sync,
} from "./api";
import type { MatchDetail, SyncReport } from "./api";
import { MatchTable } from "./MatchTable";

/**
 * The Dashboard: every match across the watchlist, worst first.
 *
 * React ideas in this file:
 * - *Query keys with parameters*: the cache key is
 *   ["matches", filter, assetId] — change the filter/asset and
 *   React Query treats it as a different question: it fetches that
 *   combination and keeps the others cached. The same key-prefix
 *   trick is how mutations invalidate "all matches questions" at once.
 * - *Conditional rendering*: spinner vs button label, report panel,
 *   loading/error/empty states are all `condition ? <jsx/> : null`
 *   (or early returns) — React reconciles what actually changes.
 * - *Local UI state*: `filter`, `assetFilter`, `lastReport` are
 *   useState values in this component; server data comes from queries.
 */

type MatchFilter = "active" | "all" | "fixed" | "ignored";

const FILTER_OPTIONS: ReadonlyArray<{ value: MatchFilter; label: string }> = [
  { value: "active", label: "Active" },
  { value: "all", label: "All" },
  { value: "fixed", label: "Fixed" },
  { value: "ignored", label: "Ignored" },
];

/**
 * Fetch matches for a filter. VW-10: the server now accepts
 * `?status=all` (every status, server-sorted in one snapshot), so
 * "all" is a single request like the exact-status filters —
 * "active" still omits `status` to use the server's default.
 */
async function fetchMatchesForFilter(
  filter: MatchFilter,
  assetId: number | undefined,
): Promise<MatchDetail[]> {
  return listMatches({
    asset_id: assetId,
    status: filter === "active" ? undefined : filter,
  });
}

function SyncReportSummary({ report }: { report: SyncReport }) {
  return (
    <div className="space-y-2 rounded border border-neutral-300 bg-neutral-50 p-3">
      <div className="flex flex-wrap gap-x-6 gap-y-1 text-sm">
        <span>
          <strong>{report.new_matches}</strong> new
        </span>
        <span>
          <strong>{report.newly_fixed}</strong> newly fixed
        </span>
        <span>
          <strong>{report.assets_failed}</strong> failed assets
        </span>
        <span>
          <strong>{report.assets_ok}</strong> assets synced
        </span>
      </div>
      {report.kev_warning !== null && (
        <p className="rounded border border-amber-300 bg-amber-50 p-2 text-sm text-amber-900">
          {report.kev_warning}
        </p>
      )}
      {report.errors.length > 0 && (
        <div className="rounded border border-red-300 bg-red-50 p-2 text-sm text-red-900">
          <p className="font-medium">Sync finished with errors:</p>
          <ul className="mt-1 list-disc pl-5">
            {report.errors.map((error, index) => (
              <li key={`${error}-${index}`}>{error}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

export function DashboardView() {
  const queryClient = useQueryClient();

  const [filter, setFilter] = useState<MatchFilter>("active");
  // "" means "all assets"; otherwise the selected asset id as a string
  // (select elements always produce strings — we parse when querying).
  const [assetFilter, setAssetFilter] = useState("");
  const [lastReport, setLastReport] = useState<SyncReport | null>(null);
  const [syncInfo, setSyncInfo] = useState<string | null>(null);
  const [syncError, setSyncError] = useState<string | null>(null);

  const assetId = assetFilter === "" ? undefined : Number(assetFilter);

  // The asset dropdown's options (also invalidated after sync).
  const assetsQuery = useQuery({ queryKey: ["assets"], queryFn: listAssets });

  // VW-14: if the selected asset was deleted elsewhere, fall back to
  // "all assets" once the loaded list no longer contains it (instead
  // of filtering by a dead id while the select shows nothing sensible).
  // While assets are still loading (data undefined) keep the selection.
  const effectiveAssetId =
    assetId !== undefined &&
    assetsQuery.data !== undefined &&
    !assetsQuery.data.some((a) => a.id === assetId)
      ? undefined
      : assetId;

  const matchesQuery = useQuery({
    // Parameters live IN the key: each filter/asset combination is
    // its own cached question (see the file header).
    queryKey: ["matches", filter, effectiveAssetId ?? null],
    queryFn: () => fetchMatchesForFilter(filter, effectiveAssetId),
  });

  const syncMutation = useMutation({
    mutationFn: sync,
    onSuccess: (report) => {
      setLastReport(report);
      setSyncInfo(null);
      setSyncError(null);
      void queryClient.invalidateQueries({ queryKey: ["matches"] });
      void queryClient.invalidateQueries({ queryKey: ["assets"] });
    },
    onError: (err) => {
      // VW-13: a failed/409 sync must not leave the previous report on
      // screen as if it were current.
      setLastReport(null);
      if (err instanceof ApiError && err.status === 409) {
        // Another tab/client is syncing: informational, not a failure.
        setSyncInfo("A sync is already running.");
        setSyncError(null);
      } else {
        setSyncError(errorMessage(err));
        setSyncInfo(null);
      }
    },
  });

  function handleSync() {
    setSyncInfo(null);
    setSyncError(null);
    // VW-13: the previous report is stale the moment a new sync starts.
    setLastReport(null);
    syncMutation.mutate();
  }

  const matches = matchesQuery.data;

  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <h2 className="text-xl font-semibold">Dashboard</h2>
        <button
          type="button"
          disabled={syncMutation.isPending}
          onClick={handleSync}
          className="inline-flex items-center gap-2 rounded bg-neutral-900 px-3 py-1.5 text-white disabled:opacity-50"
        >
          {syncMutation.isPending && (
            <span
              aria-hidden="true"
              className="inline-block h-3.5 w-3.5 animate-spin rounded-full border-2 border-white/40 border-t-white motion-reduce:animate-none"
            />
          )}
          {syncMutation.isPending ? "Syncing…" : "Sync now"}
        </button>
      </div>

      {syncInfo !== null && (
        <p role="status" className="rounded border border-blue-300 bg-blue-50 p-2 text-sm text-blue-900">
          {syncInfo}
        </p>
      )}
      {syncError !== null && (
        <p role="alert" className="rounded border border-red-300 bg-red-50 p-2 text-sm text-red-800">
          {syncError}
        </p>
      )}
      {lastReport !== null && <SyncReportSummary report={lastReport} />}

      <div className="flex flex-wrap items-center gap-2">
        <div className="flex gap-1" role="group" aria-label="Status filter">
          {FILTER_OPTIONS.map((option) => (
            <button
              key={option.value}
              type="button"
              aria-pressed={filter === option.value}
              onClick={() => setFilter(option.value)}
              className={
                filter === option.value
                  ? "rounded bg-neutral-900 px-3 py-1.5 text-sm text-white"
                  : "rounded border border-neutral-300 px-3 py-1.5 text-sm"
              }
            >
              {option.label}
            </button>
          ))}
        </div>
        <label className="text-sm">
          Asset:{" "}
          <select
            className="rounded border border-neutral-300 px-2 py-1.5 text-sm"
            value={effectiveAssetId === undefined ? "" : String(effectiveAssetId)}
            onChange={(e) => setAssetFilter(e.target.value)}
          >
            <option value="">All assets</option>
            {(assetsQuery.data ?? []).map((asset) => (
              <option key={asset.id} value={asset.id}>
                {asset.name} ({asset.ecosystem} {asset.version})
              </option>
            ))}
          </select>
        </label>
      </div>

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
            {filter === "active" ? (
              lastReport === null ? (
                <>
                  No matches yet. <strong>Sync now</strong> to check your assets against OSV
                  and the KEV catalog.
                </>
              ) : lastReport.assets_failed === 0 ? (
                <>Nothing currently affects your watchlist.</>
              ) : (
                <>
                  No matches found — but the last sync failed for{" "}
                  {lastReport.assets_failed} asset(s), so this may be incomplete. See
                  the errors above and try <strong>Sync now</strong> again.
                </>
              )
            ) : (
              <>No {filter} matches.</>
            )}
          </p>
        ) : (
          <MatchTable matches={matches} />
        ))}
    </section>
  );
}
