import { useState } from "react";
import { DashboardView } from "./Dashboard";
import { WatchlistView } from "./Watchlist";
import { AssetDetailView } from "./AssetDetail";

/**
 * App shell: header + view switching by state (no router library).
 *
 * "Which view is showing" lives HERE, in the parent, because two
 * children interact with it: the nav buttons choose Dashboard /
 * Watchlist, and a Watchlist row's Details button opens the asset
 * detail. Sharing that decision means *lifting state up*: the
 * `view` value and its setter live in App, and children receive
 * callbacks as props (`onViewAsset`, `onBack`) instead of owning
 * navigation themselves. Changing `view` re-renders the matching
 * section below — conditional rendering, no URLs involved.
 */
// VW-14: asset detail carries only the asset ID, not a click-time
// snapshot — AssetDetailView reads the current asset from the
// ["assets"] query cache.
type View =
  | { kind: "dashboard" }
  | { kind: "watchlist" }
  | { kind: "assetDetail"; assetId: number };

export default function App() {
  const [view, setView] = useState<View>({ kind: "dashboard" });

  const navButtonClass = (active: boolean) =>
    active
      ? "rounded bg-neutral-900 px-3 py-1.5 text-white"
      : "rounded border border-neutral-300 px-3 py-1.5";

  return (
    <div className="mx-auto max-w-6xl px-4 py-6">
      <header className="mb-6 flex flex-wrap items-center gap-4 border-b border-neutral-200 pb-4">
        <h1 className="text-2xl font-bold">Vuln Watch</h1>
        <nav className="flex gap-2" aria-label="Views">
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
            Watchlist
          </button>
        </nav>
      </header>

      {view.kind === "dashboard" && <DashboardView />}
      {view.kind === "watchlist" && (
        <WatchlistView
          onViewAsset={(asset) => setView({ kind: "assetDetail", assetId: asset.id })}
        />
      )}
      {view.kind === "assetDetail" && (
        <AssetDetailView
          assetId={view.assetId}
          onBack={() => setView({ kind: "watchlist" })}
        />
      )}
    </div>
  );
}
