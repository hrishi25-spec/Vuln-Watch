import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { listAssets } from "./api";
import { DashboardView } from "./Dashboard";
import { WatchlistView } from "./Watchlist";
import { AssetDetailView } from "./AssetDetail";
import { BrandMark, ThemeToggle } from "./ui";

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
      ? "inline-flex h-8 items-center gap-2 rounded-md bg-raised px-3 text-sm font-medium text-ink shadow-sm ring-1 ring-border"
      : "inline-flex h-8 items-center gap-2 rounded-md px-3 text-sm font-medium text-muted transition-colors hover:bg-subtle hover:text-ink";

  return (
    <div className="min-h-screen bg-page font-sans text-ink">
      <header className="sticky top-0 z-20 border-b border-border bg-surface">
        <div className="mx-auto flex max-w-[1280px] flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6 lg:px-8">
          <div className="flex items-center gap-3">
            <BrandMark />
            <div className="flex items-baseline gap-2.5">
              <h1 className="text-base font-semibold tracking-tight text-ink">
                Vuln Watch
              </h1>
              <span className="hidden font-mono text-[11px] tracking-wide text-muted md:inline-block">
                OSV · CISA KEV
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <nav
              className="inline-flex items-center gap-0.5 rounded-lg border border-border bg-subtle p-1"
              aria-label="Primary views"
            >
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
                  <span className="rounded bg-subtle px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-muted ring-1 ring-inset ring-border">
                    {assetCount}
                  </span>
                )}
              </button>
            </nav>
            <ThemeToggle />
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1280px] px-4 py-6 sm:px-6 lg:px-8">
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
