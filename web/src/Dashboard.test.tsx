import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import * as api from "./api";
import { DashboardView } from "./Dashboard";
import {
  deferred,
  makeAsset,
  makeMatch,
  makeVulnerability,
  renderWithClient,
} from "./test-utils";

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

const asset = makeAsset();
const match = makeMatch({ asset });

function renderDashboard() {
  return renderWithClient(
    <DashboardView
      syncPending={false}
      syncInfo={null}
      syncError={null}
      lastReport={null}
      onSync={vi.fn()}
      onDismissReport={vi.fn()}
    />,
  );
}

describe("Dashboard placeholder-data handling (W-02)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    listAssetsMock.mockResolvedValue([asset]);
  });

  it("hides stale counts behind 'Updating matches' while loading, then hides the strip entirely on error", async () => {
    const fixed = deferred<Awaited<ReturnType<typeof api.listMatches>>>();
    listMatchesMock.mockImplementation(async (params) =>
      params?.status === "fixed" ? fixed.promise : [match],
    );

    const { container } = renderDashboard();

    // Initial (active) load: strip labelled for the active view.
    expect(await screen.findByText(/Active exposures/)).toBeInTheDocument();
    expect(screen.getByText("Critical")).toBeInTheDocument();

    // Switch filter with the new request still in flight:
    // keepPreviousData shows the old rows, but the strip must say
    // "Updating matches" (not mislabel them as Fixed) and the table
    // dims via opacity-60.
    fireEvent.click(screen.getByRole("button", { name: "Fixed" }));
    expect(await screen.findByText(/Updating matches/)).toBeInTheDocument();
    expect(container.querySelector(".opacity-60")).not.toBeNull();

    // The new request fails: error banner shows and the stale strip
    // disappears entirely instead of sitting above the error.
    await act(async () => {
      fixed.reject(new Error("boom"));
    });
    expect(
      await screen.findByText(/Couldn't load matches/),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(screen.queryByText(/Updating matches|Active exposures/)).toBeNull(),
    );
    expect(screen.queryByText("Critical")).toBeNull();
  });

  it("shows 'Updating matches…' instead of an empty-filter banner while switching from an empty view", async () => {
    const ignored = deferred<Awaited<ReturnType<typeof api.listMatches>>>();
    listMatchesMock.mockImplementation(async (params) => {
      if (params?.status === "ignored") return ignored.promise;
      return [];
    });

    renderDashboard();
    expect(await screen.findByText("No active exposures")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Ignored" }));
    expect(await screen.findByText("Updating matches…")).toBeInTheDocument();
    expect(screen.queryByText("No ignored matches")).toBeNull();

    await act(async () => {
      ignored.resolve([
        makeMatch({
          asset,
          status: "ignored",
          vulnerability: makeVulnerability({ id: "GHSA-ign1-2222-3333" }),
        }),
      ]);
    });
    expect(
      await screen.findAllByText("GHSA-ign1-2222-3333"),
    ).not.toHaveLength(0);
    expect(screen.queryByText("Updating matches…")).toBeNull();
  });
});
