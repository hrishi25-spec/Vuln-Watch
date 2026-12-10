import { useMemo, useState } from "react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ApiError,
  errorMessage,
  listAssets,
  listMatches,
  sync,
} from "./api";
import type { MatchDetail, SyncReport } from "./api";
import { MatchTable } from "./MatchTable";
import { ErrorBanner, LoadingState, SearchIcon, ShieldCheckIcon, SyncIcon } from "./ui";

type MatchFilter = "active" | "all" | "fixed" | "ignored";

const FILTER_OPTIONS: ReadonlyArray<{ value: MatchFilter; label: string }> = [
  { value: "active", label: "Active" },
  { value: "all", label: "All" },
  { value: "fixed", label: "Fixed" },
  { value: "ignored", label: "Ignored" },
];

/**
 * Fetch matches for a filter. VW-10: `?status=all` asks the server for
 * every status in one snapshot; "active" omits `status` to use the
 * server's default (new + acknowledged).
 */
async function fetchMatchesForFilter(
  filter: MatchFilter,
  assetId: number | undefined,
  signal?: AbortSignal,
): Promise<MatchDetail[]> {
  return listMatches(
    {
      asset_id: assetId,
      status: filter === "active" ? undefined : filter,
    },
    signal,
  );
}

function SyncReportSummary({
  report,
  onDismiss,
}: {
  report: SyncReport;
  onDismiss: () => void;
}) {
  return (
    <div className="space-y-3 rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-4 text-sm">
          <span className="font-semibold text-slate-900">Sync completed</span>
          <div className="flex flex-wrap items-center gap-2 font-mono text-xs tabular-nums">
            <span className="rounded-md border border-sky-200 bg-sky-50 px-2 py-0.5 text-sky-900">
              +{report.new_matches} new
            </span>
            <span className="rounded-md border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-emerald-900">
              {report.newly_fixed} fixed
            </span>
            <span className="rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 text-slate-700">
              {report.assets_ok} synced
            </span>
            {report.assets_failed > 0 && (
              <span className="rounded-md border border-red-200 bg-red-50 px-2 py-0.5 text-red-800">
                {report.assets_failed} failed
              </span>
            )}
          </div>
        </div>
        <button
          type="button"
          onClick={onDismiss}
          className="rounded-md px-2 py-1 text-xs font-medium text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-800"
        >
          Dismiss
        </button>
      </div>

      {report.kev_warning !== null && (
        <p className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-sm text-amber-900">
          {report.kev_warning}
        </p>
      )}

      {report.errors.length > 0 && (
        <div className="rounded-lg border border-red-200 bg-red-50 px-3 py-2.5 text-sm text-red-900">
          <p className="font-medium">Sync finished with errors:</p>
          <ul className="mt-1 list-disc space-y-0.5 pl-5 text-xs">
            {report.errors.map((error, index) => (
              <li key={`${error}-${index}`}>{error}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function TelemetryStrip({ matches }: { matches: MatchDetail[] }) {
  const criticalCount = matches.filter((m) => m.priority === "Critical").length;
  const highCount = matches.filter((m) => m.priority === "High").length;
  const updateCount = matches.filter((m) => m.priority === "UpdateNow").length;
  const untriagedCount = matches.filter((m) => m.status === "new").length;

  const cards = [
    {
      label: "Critical / KEV",
      value: criticalCount,
      hint: "Actively exploited",
      dot: "bg-red-600",
      valueColor: criticalCount > 0 ? "text-red-700" : "text-slate-900",
    },
    {
      label: "High Priority",
      value: highCount,
      hint: "High or critical severity",
      dot: "bg-orange-500",
      valueColor: highCount > 0 ? "text-orange-800" : "text-slate-900",
    },
    {
      label: "Update Now",
      value: updateCount,
      hint: "Fix version published",
      dot: "bg-amber-500",
      valueColor: "text-slate-900",
    },
    {
      label: "Untriaged",
      value: untriagedCount,
      hint: "Status: New",
      dot: "bg-sky-500",
      valueColor: "text-slate-900",
    },
  ];

  return (
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      {cards.map((card) => (
        <div
          key={card.label}
          className="rounded-xl border border-slate-200 bg-white px-4 py-3.5 shadow-xs"
        >
          <div className="flex items-center gap-2 text-xs font-medium text-slate-500">
            <span
              aria-hidden="true"
              className={`h-2 w-2 rounded-full ${card.dot}`}
            />
            <span>{card.label}</span>
          </div>
          <div
            className={`mt-1.5 font-mono text-2xl font-semibold tabular-nums tracking-tight ${card.valueColor}`}
          >
            {card.value}
          </div>
          <div className="mt-0.5 text-[11px] text-slate-500">{card.hint}</div>
        </div>
      ))}
    </div>
  );
}

export function DashboardView() {
  const queryClient = useQueryClient();

  const [filter, setFilter] = useState<MatchFilter>("active");
  const [assetFilter, setAssetFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [lastReport, setLastReport] = useState<SyncReport | null>(null);
  const [syncInfo, setSyncInfo] = useState<string | null>(null);
  const [syncError, setSyncError] = useState<string | null>(null);

  const assetId = assetFilter === "" ? undefined : Number(assetFilter);

  const assetsQuery = useQuery({
    queryKey: ["assets"],
    queryFn: ({ signal }) => listAssets(signal),
  });

  // VW-14: fall back to "all assets" if the selected asset disappeared.
  const effectiveAssetId =
    assetId !== undefined &&
    assetsQuery.data !== undefined &&
    !assetsQuery.data.some((a) => a.id === assetId)
      ? undefined
      : assetId;

  const matchesQuery = useQuery({
    queryKey: ["matches", filter, effectiveAssetId ?? null],
    queryFn: ({ signal }) =>
      fetchMatchesForFilter(filter, effectiveAssetId, signal),
    // Keep the current table visible while a new filter loads instead of
    // blanking to a loading state (the data is replaced, never merged).
    placeholderData: keepPreviousData,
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
      // VW-13: failed/409 sync must clear any prior sync report.
      setLastReport(null);
      if (err instanceof ApiError && err.status === 409) {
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
    // VW-13: previous report is stale as soon as a new sync begins.
    setLastReport(null);
    syncMutation.mutate();
  }

  const matches = matchesQuery.data;

  const visibleMatches = useMemo(() => {
    if (!matches) return undefined;
    const needle = searchQuery.trim().toLowerCase();
    if (!needle) return matches;
    return matches.filter((m) => {
      return (
        m.vulnerability.id.toLowerCase().includes(needle) ||
        m.vulnerability.summary.toLowerCase().includes(needle) ||
        m.asset.name.toLowerCase().includes(needle) ||
        m.vulnerability.aliases.some((alias) =>
          alias.toLowerCase().includes(needle),
        )
      );
    });
  }, [matches, searchQuery]);

  return (
    <section className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900">
            Dashboard
          </h2>
          <p className="mt-0.5 text-sm text-slate-500">
            Prioritized exposures across your watched dependencies, ranked worst
            first.
          </p>
        </div>

        <button
          type="button"
          disabled={syncMutation.isPending}
          onClick={handleSync}
          className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white shadow-xs transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-60"
        >
          <SyncIcon spinning={syncMutation.isPending} />
          <span>{syncMutation.isPending ? "Syncing…" : "Sync now"}</span>
        </button>
      </div>

      {syncInfo !== null && (
        <p
          role="status"
          className="rounded-lg border border-sky-200 bg-sky-50 px-4 py-2.5 text-sm font-medium text-sky-900"
        >
          {syncInfo}
        </p>
      )}
      {syncError !== null && <ErrorBanner message={syncError} />}
      {lastReport !== null && (
        <SyncReportSummary
          report={lastReport}
          onDismiss={() => setLastReport(null)}
        />
      )}

      {matches !== undefined && <TelemetryStrip matches={matches} />}

      <div className="flex flex-col gap-3 rounded-xl border border-slate-200 bg-white p-3 shadow-xs lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-3">
          <div
            className="inline-flex rounded-lg bg-slate-100 p-1"
            role="group"
            aria-label="Status filter"
          >
            {FILTER_OPTIONS.map((option) => {
              const active = filter === option.value;
              return (
                <button
                  key={option.value}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setFilter(option.value)}
                  className={
                    active
                      ? "rounded-md bg-white px-3 py-1 text-xs font-semibold text-slate-900 shadow-2xs"
                      : "rounded-md px-3 py-1 text-xs font-medium text-slate-600 transition-colors hover:text-slate-900"
                  }
                >
                  {option.label}
                </button>
              );
            })}
          </div>

          <label className="flex items-center gap-2 text-xs font-medium text-slate-600">
            <span>Asset</span>
            <select
              aria-label="Filter by asset"
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800 shadow-2xs transition-colors hover:border-slate-400"
              value={
                effectiveAssetId === undefined ? "" : String(effectiveAssetId)
              }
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

        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 sm:w-64 sm:flex-none">
            <span className="pointer-events-none absolute inset-y-0 left-2.5 flex items-center">
              <SearchIcon />
            </span>
            <input
              type="search"
              aria-label="Search advisories"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter CVE, GHSA, package…"
              className="w-full rounded-lg border border-slate-300 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder:text-slate-400 shadow-2xs transition-colors hover:border-slate-400"
            />
          </div>

          {matches !== undefined && visibleMatches !== undefined && (
            <span className="whitespace-nowrap font-mono text-xs tabular-nums text-slate-500">
              {searchQuery.trim()
                ? `${visibleMatches.length} of ${matches.length}`
                : `${matches.length} ${matches.length === 1 ? "match" : "matches"}`}
            </span>
          )}
        </div>
      </div>

      {assetsQuery.isError && (
        <ErrorBanner
          message={`Couldn't load assets: ${errorMessage(assetsQuery.error)}`}
          onRetry={() => void assetsQuery.refetch()}
        />
      )}

      {matchesQuery.isLoading && <LoadingState label="Loading vulnerability matches…" />}

      {matchesQuery.isError && (
        <ErrorBanner
          message={`Couldn't load matches: ${errorMessage(matchesQuery.error)}`}
          onRetry={() => void matchesQuery.refetch()}
        />
      )}

      {!matchesQuery.isLoading &&
        !matchesQuery.isError &&
        matches !== undefined &&
        visibleMatches !== undefined &&
        (matches.length === 0 ? (
          <div className="flex flex-col items-center justify-center rounded-xl border border-slate-200 bg-white px-6 py-12 text-center shadow-xs">
            <ShieldCheckIcon />
            <h3 className="mt-3 text-sm font-semibold text-slate-900">
              {filter === "active" && lastReport?.assets_failed
                ? "Sync finished with asset errors"
                : filter === "active"
                  ? "No active exposures"
                  : `No ${filter} matches`}
            </h3>
            <p className="mt-1 max-w-md text-sm text-slate-600">
              {filter === "active" ? (
                lastReport === null ? (
                  <>
                    No matches yet. Run <strong>Sync now</strong> to check your
                    watchlist against OSV.dev and the CISA KEV catalog.
                  </>
                ) : lastReport.assets_failed === 0 ? (
                  <>Nothing currently affects your watched packages.</>
                ) : (
                  <>
                    No matches found, but the last sync failed for{" "}
                    {lastReport.assets_failed} asset(s). Review the errors above
                    and run <strong>Sync now</strong> again.
                  </>
                )
              ) : (
                <>There are currently no vulnerabilities in the {filter} state.</>
              )}
            </p>
          </div>
        ) : visibleMatches.length === 0 ? (
          <div className="flex flex-col items-center justify-center rounded-xl border border-slate-200 bg-white px-6 py-10 text-center shadow-xs">
            <p className="text-sm font-medium text-slate-800">
              No matches match &ldquo;{searchQuery.trim()}&rdquo;
            </p>
            <button
              type="button"
              onClick={() => setSearchQuery("")}
              className="mt-3 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              Clear filter
            </button>
          </div>
        ) : (
          <MatchTable matches={visibleMatches} />
        ))}
    </section>
  );
}
