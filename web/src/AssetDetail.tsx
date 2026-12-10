import { useQuery } from "@tanstack/react-query";
import { errorMessage, listAssetMatches, listAssets } from "./api";
import { formatDate } from "./format";
import { MatchTable } from "./MatchTable";
import {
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
  });

  const matches = matchesQuery.data;

  return (
    <section className="space-y-5">
      <div>
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 shadow-2xs transition-colors hover:bg-slate-50 hover:text-slate-900"
        >
          <span aria-hidden="true">←</span>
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
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-2.5">
                  <h2 className="text-xl font-semibold tracking-tight text-slate-900">
                    {asset.name}
                  </h2>
                  <EcosystemBadge ecosystem={asset.ecosystem} />
                  <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-xs font-medium text-slate-800">
                    {asset.version}
                  </span>
                </div>
                <p className="text-xs text-slate-500">
                  Added{" "}
                  <span className="font-mono tabular-nums text-slate-700">
                    {formatDate(asset.created_at)}
                  </span>
                </p>
              </div>

              {matches !== undefined && (
                <div className="rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2 text-right">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
                    Active Matches
                  </div>
                  <div className="font-mono text-lg font-semibold tabular-nums text-slate-900">
                    {matches.length}
                  </div>
                </div>
              )}
            </div>

            <div className="mt-4 border-t border-slate-100 pt-3">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Notes
              </div>
              <p className="mt-1 text-sm text-slate-700">
                {asset.notes || (
                  <span className="text-slate-400">No notes recorded.</span>
                )}
              </p>
            </div>
          </div>

          <div className="space-y-3">
            <h3 className="text-base font-semibold tracking-tight text-slate-900">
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
                <div className="flex flex-col items-center justify-center rounded-xl border border-slate-200 bg-white px-6 py-10 text-center shadow-xs">
                  <ShieldCheckIcon />
                  <h4 className="mt-3 text-sm font-semibold text-slate-900">
                    No active matches for {asset.name}
                  </h4>
                  <p className="mt-1 max-w-md text-sm text-slate-600">
                    Run <strong>Sync now</strong> on the Dashboard to refresh
                    OSV.dev and CISA KEV results for your watchlist.
                  </p>
                  <button
                    type="button"
                    onClick={onGoToDashboard}
                    className="mt-4 rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-medium text-slate-700 shadow-2xs transition-colors hover:bg-slate-50"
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
