import { useQuery } from "@tanstack/react-query";
import { errorMessage, listAssetMatches, listAssets } from "./api";
import { formatDate, truncateMiddle } from "./format";
import { MatchTable } from "./MatchTable";
import {
  ArrowLeftIcon,
  EcosystemBadge,
  ErrorBanner,
  LoadingState,
  ShieldCheckIcon,
} from "./ui";

/**
 * One asset's detail view. VW-14: only the asset ID arrives as a
 * prop — the asset's fields are read from the ["assets"] query cache
 * rather than a click-time snapshot.
 */
export function AssetDetailView({
  assetId,
  onBack,
  onGoToDashboard,
}: {
  assetId: number;
  onBack: () => void;
  onGoToDashboard: () => void;
}) {
  const assetsQuery = useQuery({
    queryKey: ["assets"],
    queryFn: ({ signal }) => listAssets(signal),
  });
  const asset = assetsQuery.data?.find((a) => a.id === assetId);

  const matchesQuery = useQuery({
    queryKey: ["matches", "asset", assetId],
    queryFn: ({ signal }) => listAssetMatches(assetId, signal),
    // F-09: don't fetch matches for an asset that doesn't exist
    // (deleted in another tab / still loading the assets list).
    enabled: asset !== undefined,
  });

  const matches = matchesQuery.data;

  return (
    <section className="space-y-5">
      <div>
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1.5 rounded-md border border-border bg-surface px-3 py-1.5 text-xs font-medium text-muted transition-colors hover:bg-subtle hover:text-ink"
        >
          <ArrowLeftIcon />
          <span>Back to watchlist</span>
        </button>
      </div>

      {assetsQuery.isLoading && <LoadingState label="Loading asset details…" />}

      {assetsQuery.isError && (
        <ErrorBanner
          message={`Couldn't load asset: ${errorMessage(assetsQuery.error)}`}
          onRetry={() => void assetsQuery.refetch()}
        />
      )}

      {!assetsQuery.isLoading && !assetsQuery.isError && asset === undefined && (
        <ErrorBanner message="This asset no longer exists (it may have been deleted in another tab)." />
      )}

      {asset !== undefined && (
        <>
          <div className="rounded-lg border border-border bg-surface p-5">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="min-w-0 space-y-2">
                <div className="flex flex-wrap items-center gap-2.5">
                  <h2 className="min-w-0 break-all text-xl font-semibold tracking-tight text-ink">
                    {asset.name}
                  </h2>
                  <EcosystemBadge ecosystem={asset.ecosystem} />
                  <span
                    className="rounded border border-border bg-subtle px-2 py-0.5 font-mono text-xs font-medium text-ink"
                    title={asset.version}
                  >
                    {truncateMiddle(asset.version)}
                  </span>
                </div>
              </div>

              {matches !== undefined && (
                <div className="rounded-lg border border-border bg-subtle px-3.5 py-2 text-right">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-muted">
                    Active Matches
                  </div>
                  <div className="font-mono text-lg font-semibold tabular-nums text-ink">
                    {matches.length}
                  </div>
                </div>
              )}
            </div>

            <dl className="mt-4 grid gap-4 border-t border-border pt-4 sm:grid-cols-2">
              <div>
                <dt className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                  Notes
                </dt>
                <dd className="mt-1 text-sm text-ink">
                  {asset.notes || (
                    <span className="text-muted">No notes recorded.</span>
                  )}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                  Added
                </dt>
                <dd className="mt-1 text-sm tabular-nums text-ink">
                  {formatDate(asset.created_at)}
                </dd>
              </div>
            </dl>
          </div>

          <div className="space-y-3">
            <h3 className="text-base font-semibold tracking-tight text-ink">
              Active exposures
            </h3>

            {matchesQuery.isLoading && (
              <LoadingState label="Loading asset matches…" />
            )}

            {matchesQuery.isError && (
              <ErrorBanner
                message={`Couldn't load matches: ${errorMessage(matchesQuery.error)}`}
                onRetry={() => void matchesQuery.refetch()}
              />
            )}

            {!matchesQuery.isLoading &&
              !matchesQuery.isError &&
              matches !== undefined &&
              (matches.length === 0 ? (
                <div className="flex flex-col items-center justify-center rounded-lg border border-border bg-surface px-6 py-10 text-center">
                  <span className="flex h-14 w-14 items-center justify-center rounded-full bg-success-bg">
                    <ShieldCheckIcon className="h-7 w-7 text-success" />
                  </span>
                  <h4 className="mt-3 text-sm font-semibold text-ink">
                    No active matches for {asset.name}
                  </h4>
                  <p className="mt-1 max-w-md text-sm text-muted">
                    Run <strong>Sync now</strong> on the Dashboard to refresh
                    OSV.dev and CISA KEV results for your watchlist.
                  </p>
                  <button
                    type="button"
                    onClick={onGoToDashboard}
                    className="mt-4 rounded-lg border border-border-strong bg-surface px-3.5 py-1.5 text-xs font-medium text-muted transition-colors hover:bg-subtle"
                  >
                    Go to Dashboard
                  </button>
                </div>
              ) : (
                <MatchTable matches={matches} showAsset={false} />
              ))}
          </div>
        </>
      )}
    </section>
  );
}
