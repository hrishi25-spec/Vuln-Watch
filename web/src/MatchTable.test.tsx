import { QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import * as api from "./api";
import type { Match } from "./api";
import { MatchTable } from "./MatchTable";
import {
  deferred,
  makeMatch,
  makePatchedMatch,
  makeVulnerability,
  renderWithClient,
} from "./test-utils";

vi.mock("./api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./api")>();
  return { ...actual, patchMatchStatus: vi.fn() };
});

const patchMock = vi.mocked(api.patchMatchStatus);

const matchA = makeMatch({
  id: 11,
  vulnerability: makeVulnerability({ id: "GHSA-aaaa-1111-2222" }),
});
const matchB = makeMatch({
  id: 22,
  vulnerability: makeVulnerability({ id: "GHSA-bbbb-3333-4444" }),
});

describe("MatchTable per-row pending state (W-01)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("clears each row's pending state independently when PATCHes settle concurrently", async () => {
    const pending = new Map<number, ReturnType<typeof deferred<Match>>>();
    patchMock.mockImplementation((id) => {
      const d = deferred<Match>();
      pending.set(id, d);
      return d.promise;
    });

    renderWithClient(<MatchTable matches={[matchA, matchB]} />);

    // Desktop table renders first in the DOM (mobile cards duplicate
    // the same buttons); index 0 is the desktop row's button.
    const ackA = screen.getAllByRole("button", {
      name: "Acknowledge GHSA-aaaa-1111-2222",
    })[0];
    const ignoreB = screen.getAllByRole("button", {
      name: "Ignore GHSA-bbbb-3333-4444",
    })[0];

    fireEvent.click(ackA);
    await waitFor(() => expect(patchMock).toHaveBeenCalledTimes(1));
    expect(patchMock).toHaveBeenCalledWith(11, "acknowledged");
    await waitFor(() => expect(ackA).toBeDisabled());

    // Second row patched while the first is still in flight — the
    // original bug overwrote the first call's onSettled here and
    // stranded row A's id in pendingIds forever.
    fireEvent.click(ignoreB);
    await waitFor(() => expect(patchMock).toHaveBeenCalledTimes(2));
    expect(patchMock).toHaveBeenLastCalledWith(22, "ignored");
    await waitFor(() => expect(ignoreB).toBeDisabled());
    expect(ackA).toBeDisabled();

    // Settling row A re-enables ONLY row A.
    await act(async () => {
      pending.get(11)?.resolve(makePatchedMatch(matchA));
    });
    await waitFor(() => expect(ackA).not.toBeDisabled());
    expect(ignoreB).toBeDisabled();

    // Settling row B re-enables it too.
    await act(async () => {
      pending.get(22)?.resolve(makePatchedMatch(matchB));
    });
    await waitFor(() => expect(ignoreB).not.toBeDisabled());
    expect(ackA).not.toBeDisabled();
  });

  it("removes line-clamp-2 from the desktop summary when expanded (W-03)", () => {
    const detailedMatch = makeMatch({
      id: 33,
      vulnerability: makeVulnerability({
        id: "GHSA-cccc-5555-6666",
        summary: "Detailed advisory summary text for clamp toggle",
      }),
    });

    renderWithClient(<MatchTable matches={[detailedMatch]} />);

    const table = screen.getByRole("table");
    const summary = within(table).getByText(
      "Detailed advisory summary text for clamp toggle",
    );
    expect(summary).toHaveClass("line-clamp-2");

    fireEvent.click(
      within(table).getByRole("button", {
        name: "Inspect advisory details for GHSA-cccc-5555-6666",
      }),
    );
    expect(summary).not.toHaveClass("line-clamp-2");
  });

  it("hides stale row errors once a match transitions to fixed", async () => {
    patchMock.mockRejectedValueOnce(
      new api.ApiError(409, "Fixed match cannot be reopened"),
    );

    const { queryClient, rerender } = renderWithClient(
      <MatchTable matches={[matchA]} />,
    );

    fireEvent.click(
      screen.getAllByRole("button", {
        name: "Acknowledge GHSA-aaaa-1111-2222",
      })[0],
    );
    expect(
      await screen.findAllByText("Fixed match cannot be reopened"),
    ).not.toHaveLength(0);

    rerender(
      <QueryClientProvider client={queryClient}>
        <MatchTable matches={[{ ...matchA, status: "fixed" }]} />
      </QueryClientProvider>,
    );
    expect(screen.queryByText("Fixed match cannot be reopened")).toBeNull();
  });
});
