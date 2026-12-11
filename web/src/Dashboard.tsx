import { useMemo, useState } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { errorMessage, listAssets, listMatches } from "./api";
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
  const hasFailure = report.assets_failed > 0 || report.errors.length > 0;
  const hasWarning = report.kev_warning !== null;
  const dotClass = hasFailure
    ? "bg-danger-solid"
    : hasWarning
      ? "bg-warning"
      : "bg-success";
  return (
    <div className="space-y-3 rounded-lg border border-border bg-surface px-4 py-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
          <span
            aria-hidden="true"
            className={`h-2 w-2 shrink-0 rounded-full ${dotClass}`}
          />
          <span className="font-semibold text-ink">Sync completed</span>
          <span className="font-mono text-xs tabular-nums text-muted">
            +{report.new_matches} new · {report.newly_fixed} fixed ·{" "}
            {report.assets_ok} synced
            {report.assets_failed > 0 && (
              <span className="font-medium text-danger">
                {" "}
                · {report.assets_failed} failed
              </span>
            )}
          </span>
        </div>
        <button
          type="button"
          onClick={onDismiss}
          className="rounded-md px-2 py-1 text-xs font-medium text-muted transition-colors hover:bg-subtle hover:text-ink"
        >
          Dismiss
        </button>
      </div>

      {report.kev_warning !== null && (
        <p className="rounded-md border border-warning-border bg-warning-bg px-3 py-2 text-sm text-warning">
          {report.kev_warning}
        </p>
      )}

      {report.errors.length > 0 && (
        <div className="rounded-md border border-danger-border bg-danger-bg px-3 py-2.5 text-sm text-danger">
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

function TelemetryStrip({
  matches,
  contextLabel,
}: {
  matches: MatchDetail[];
  contextLabel: string;
}) {
  const cards = [
    {
      label: "Critical",
      value: matches.filter((m) => m.priority === "Critical").length,
      bar: "border-critical-bg",
      valueColor: "text-danger",
    },
    {
      label: "High",
      value: matches.filter((m) => m.priority === "High").length,
      bar: "border-high-text",
      valueColor: "text-high-text",
    },
    {
      label: "Update Now",
      value: matches.filter((m) => m.priority === "UpdateNow").length,
      bar: "border-update-text",
      valueColor: "text-ink",
    },
    {
      label: "Low",
      value: matches.filter((m) => m.priority === "Low").length,
      bar: "border-low-text",
      valueColor: "text-ink",
    },
    {
      label: "In CISA KEV",
      value: matches.filter((m) => m.vulnerability.in_kev).length,
      bar: "border-danger-solid",
      valueColor: "text-danger",
    },
  ];

  return (
    <div className="space-y-1.5">
      {/* F-09: name the filtered set the counts describe, so e.g. the
          Fixed view's KEV count doesn't read as active exposure. */}
      <p className="text-xs text-muted">{contextLabel} — counts from the current filter</p>
      <div className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-border bg-border sm:grid-cols-3 xl:grid-cols-5">
      {cards.map((card, index) => (
        <div
          key={card.label}
          className={`border-l-2 bg-surface px-4 py-3 ${card.value > 0 ? card.bar : "border-l-border"} ${index === cards.length - 1 ? "col-span-2 xl:col-span-1" : ""}`}
        >
          <div className="text-[11px] font-semibold uppercase tracking-wider text-muted">
            {card.label}
          </div>
          <div
            className={`mt-1 text-2xl font-semibold leading-none tabular-nums tracking-tight ${card.value > 0 ? card.valueColor : "text-ink"}`}
          >
            {card.value}
          </div>
        </div>
      ))}
      </div>
    </div>
  );
}

export function DashboardView({
  syncPending,
  syncInfo,
  syncError,
  lastReport,
  onSync,
  onDismissReport,
}: {
  syncPending: boolean;
  syncInfo: string | null;
  syncError: string | null;
  lastReport: SyncReport | null;
  onSync: () => void;
  onDismissReport: () => void;
}) {
  const [filter, setFilter] = useState<MatchFilter>("active");
  const [assetFilter, setAssetFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");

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

  // F-04: the sync mutation and its report/info/error state live in
  // App (props above), so tab switches no longer discard them.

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
          <h2 className="text-xl font-semibold tracking-tight text-ink">
            Dashboard
          </h2>
          <p className="mt-0.5 text-sm text-muted">
            Prioritized exposures across your watched dependencies, ranked worst
            first.
          </p>
        </div>
      </div>

      {syncInfo !== null && (
        <p
          role="status"
          className="rounded-lg border border-border bg-accent-bg px-4 py-2.5 text-sm font-medium text-accent"
        >
          {syncInfo}
        </p>
      )}
      {syncError !== null && <ErrorBanner message={syncError} />}
      {lastReport !== null && (
        <SyncReportSummary
          report={lastReport}
          onDismiss={onDismissReport}
        />
      )}

      {!matchesQuery.isError && matches !== undefined && (
        <TelemetryStrip
          matches={matches}
          contextLabel={
            // Placeholder data is the PREVIOUS filter's rows — don't
            // label its counts with the new filter's name.
            matchesQuery.isPlaceholderData
              ? "Updating matches"
              : filter === "active"
                ? "Active exposures"
                : filter === "all"
                  ? "All matches"
                  : filter === "fixed"
                    ? "Fixed matches"
                    : "Ignored matches"
          }
        />
      )}

      <div className="flex flex-col gap-3 rounded-lg border border-border bg-surface p-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex shrink-0 flex-wrap items-center gap-3">
          <div
            className="inline-flex rounded-lg bg-subtle p-1"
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
                      ? "inline-flex h-7 items-center rounded-md bg-surface px-3 text-xs font-semibold text-ink shadow-sm ring-1 ring-border"
                      : "inline-flex h-7 items-center rounded-md px-3 text-xs font-medium text-muted transition-colors hover:text-ink"
                  }
                >
                  {option.label}
                </button>
              );
            })}
          </div>

          <label className="flex min-w-0 items-center gap-2 text-xs font-medium text-muted">
            <span>Asset</span>
            <select
              aria-label="Filter by asset"
              className="h-8 w-48 max-w-full min-w-0 truncate rounded-md border border-border bg-surface px-2.5 text-[13px] font-medium text-ink transition-colors hover:border-border-strong"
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
          <div className="relative w-full min-w-0 sm:w-56">
            <span className="pointer-events-none absolute inset-y-0 left-2.5 flex items-center">
              <SearchIcon />
            </span>
            <input
              type="search"
              aria-label="Search advisories"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter CVE, GHSA, package…"
              className="h-8 w-full rounded-md border border-border bg-surface pl-8 pr-3 text-[13px] text-ink placeholder:text-muted transition-colors hover:border-border-strong"
            />
          </div>

          {!matchesQuery.isError && matches !== undefined && visibleMatches !== undefined && (
            <span className="whitespace-nowrap text-xs tabular-nums text-muted">
              {searchQuery.trim()
                ? `${visibleMatches.length} of ${matches.length}`
                : `${matches.length} ${matches.length === 1 ? "match" : "matches"}`}
            </span>
          )}

          <button
            type="button"
            disabled={syncPending}
            onClick={onSync}
            className="inline-flex h-8 items-center gap-2 rounded-md bg-accent-solid px-3.5 text-sm font-medium text-white transition-colors hover:bg-accent-solid-hover disabled:cursor-not-allowed disabled:opacity-60"
          >
            <SyncIcon spinning={syncPending} />
            <span>{syncPending ? "Syncing…" : "Sync now"}</span>
          </button>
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
        (matches.length === 0 && matchesQuery.isPlaceholderData ? (
          <div
            className="flex flex-col items-center justify-center rounded-lg border border-border bg-surface px-6 py-12 text-center opacity-60 transition-opacity"
            aria-live="polite"
          >
            <p className="text-sm font-medium text-muted">Updating matches…</p>
          </div>
        ) : matches.length === 0 ? (
          <div className="flex flex-col items-center justify-center rounded-lg border border-border bg-surface px-6 py-12 text-center">
            <span className="flex h-14 w-14 items-center justify-center rounded-full bg-success-bg">
              <ShieldCheckIcon className="h-7 w-7 text-success" />
            </span>
            <h3 className="mt-3 text-sm font-semibold text-ink">
              {filter === "active" && lastReport?.assets_failed
                ? "Sync finished with asset errors"
                : filter === "active"
                  ? "No active exposures"
                  : `No ${filter} matches`}
            </h3>
            <p className="mt-1 max-w-md text-sm text-muted">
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
          <div className="flex flex-col items-center justify-center rounded-lg border border-border bg-surface px-6 py-10 text-center">
            <span className="mb-3 flex h-11 w-11 items-center justify-center rounded-full bg-subtle">
              <SearchIcon className="h-5 w-5 text-muted" />
            </span>
            <p className="text-sm font-medium text-ink">
              No matches match &ldquo;{searchQuery.trim()}&rdquo;
            </p>
            <button
              type="button"
              onClick={() => setSearchQuery("")}
              className="mt-3 rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs font-medium text-muted hover:bg-subtle"
            >
              Clear filter
            </button>
          </div>
        ) : (
          <div
            className={
              matchesQuery.isPlaceholderData
                ? "opacity-60 transition-opacity"
                : "transition-opacity"
            }
          >
            <MatchTable matches={visibleMatches} />
          </div>
        ))}
    </section>
  );
}
