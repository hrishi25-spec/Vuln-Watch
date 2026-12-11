import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import * as api from "./api";
import type { SyncReport } from "./api";
import App from "./App";
import { deferred, makeAsset, makeMatch, renderWithClient } from "./test-utils";

vi.mock("./api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./api")>();
  return {
    ...actual,
    listAssets: vi.fn(),
    listMatches: vi.fn(),
    sync: vi.fn(),
  };
});

const listAssetsMock = vi.mocked(api.listAssets);
const listMatchesMock = vi.mocked(api.listMatches);
const syncMock = vi.mocked(api.sync);

const REPORT: SyncReport = {
  assets_ok: 1,
  assets_failed: 0,
  new_matches: 0,
  newly_fixed: 0,
  skipped_records: 0,
  kev_warning: null,
  errors: [],
};

describe("App sync state across tab switches (F-04)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    listAssetsMock.mockResolvedValue([makeAsset()]);
    listMatchesMock.mockResolvedValue([makeMatch()]);
  });

  it("preserves pending state and the sync report when navigating away mid-sync and back", async () => {
    const pending = deferred<SyncReport>();
    syncMock.mockReturnValue(pending.promise);

    renderWithClient(<App />);

    const syncNow = await screen.findByRole("button", { name: /Sync now/ });
    fireEvent.click(syncNow);
    expect(
      await screen.findByRole("button", { name: /Syncing/ }),
    ).toBeDisabled();

    // Navigate away mid-sync and back: the button must still be
    // pending (state lives in App, not the unmounted dashboard).
    fireEvent.click(screen.getByRole("button", { name: /Watchlist/ }));
    expect(await screen.findByText("Add watched asset")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Dashboard" }));
    expect(
      await screen.findByRole("button", { name: /Syncing/ }),
    ).toBeDisabled();

    // Completion while back on the dashboard shows the report…
    await act(async () => {
      pending.resolve(REPORT);
    });
    expect(await screen.findByText("Sync completed")).toBeInTheDocument();

    // …and it survives another round-trip to Watchlist and back.
    fireEvent.click(screen.getByRole("button", { name: /Watchlist/ }));
    await screen.findByText("Add watched asset");
    fireEvent.click(screen.getByRole("button", { name: "Dashboard" }));
    await waitFor(() =>
      expect(screen.getByText("Sync completed")).toBeInTheDocument(),
    );
  });
});
