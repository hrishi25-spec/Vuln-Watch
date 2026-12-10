import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { listAssets } from "./api";
import { DashboardView } from "./Dashboard";
import { WatchlistView } from "./Watchlist";
import { AssetDetailView } from "./AssetDetail";
import { BrandMark } from "./ui";

/**
 * App shell: persistent top bar + view switching by state (no router library).
 * VW-14: asset detail carries only the asset ID, not a click-time
 * snapshot — AssetDetailView reads the current asset from the
 * ["assets"] query cache.
 */
type View =
  | { kind: "dashboard" }
  | { kind: "watchlist" }
  | { kind: "assetDetail"; assetId: number };

export default function App() {
  const [view, setView] = useState<View>({ kind: "dashboard" });
  const assetsQuery = useQuery({
    queryKey: ["assets"],
    queryFn: ({ signal }) => listAssets(signal),
  });
  const assetCount = assetsQuery.data?.length;

  const navButtonClass = (active: boolean) =>
    active
      ? "inline-flex items-center gap-2 rounded-lg bg-white/12 px-3.5 py-1.5 text-sm font-medium text-white shadow-2xs ring-1 ring-inset ring-white/15 focus-visible:outline-sky-400"
      : "inline-flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-sm font-medium text-slate-300 transition-colors hover:bg-white/8 hover:text-white focus-visible:outline-sky-400";

  return (
    <div className="min-h-screen bg-[#f4f6f9] text-slate-900">
      <header className="border-b border-slate-800 bg-slate-950 text-white">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-3.5 sm:px-6 lg:px-8">
          <div className="flex items-center gap-3">
            <BrandMark />
            <div className="flex items-baseline gap-2.5">
              <h1 className="text-base font-semibold tracking-tight text-white sm:text-lg">
                Vuln Watch
              </h1>
              <span className="hidden rounded border border-slate-700/80 bg-slate-900 px-1.5 py-0.5 font-mono text-[11px] font-medium tracking-wide text-slate-400 sm:inline-block">
                OSV · CISA KEV
              </span>
            </div>
          </div>

          <nav className="flex items-center gap-1.5" aria-label="Primary views">
            <button
              type="button"
              aria-pressed={view.kind === "dashboard"}
              onClick={() => setView({ kind: "dashboard" })}
              className={navButtonClass(view.kind === "dashboard")}
            >
              Dashboard
            </button>
            <button
              type="button"
              aria-pressed={view.kind !== "dashboard"}
              onClick={() => setView({ kind: "watchlist" })}
              className={navButtonClass(view.kind !== "dashboard")}
            >
              <span>Watchlist</span>
              {assetCount !== undefined && (
                <span
                  className={`rounded-full px-2 py-0.5 font-mono text-[11px] tabular-nums ${
                    view.kind !== "dashboard"
                      ? "bg-white/15 text-white"
                      : "bg-slate-800 text-slate-300"
                  }`}
                >
                  {assetCount}
                </span>
              )}
            </button>
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:px-8">
        {view.kind === "dashboard" && <DashboardView />}
        {view.kind === "watchlist" && (
          <WatchlistView
            onViewAsset={(asset) =>
              setView({ kind: "assetDetail", assetId: asset.id })
            }
          />
        )}
        {view.kind === "assetDetail" && (
          <AssetDetailView
            assetId={view.assetId}
            onBack={() => setView({ kind: "watchlist" })}
            onGoToDashboard={() => setView({ kind: "dashboard" })}
          />
        )}
      </main>
    </div>
  );
}
