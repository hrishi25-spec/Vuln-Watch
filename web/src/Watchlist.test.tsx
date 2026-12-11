import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import * as api from "./api";
import type { Asset } from "./api";
import { WatchlistView } from "./Watchlist";
import { makeAsset, renderWithClient } from "./test-utils";

vi.mock("./api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./api")>();
  return {
    ...actual,
    listAssets: vi.fn(),
    createAsset: vi.fn(),
    updateAsset: vi.fn(),
    deleteAsset: vi.fn(),
  };
});

const listAssetsMock = vi.mocked(api.listAssets);
const deleteAssetMock = vi.mocked(api.deleteAsset);

describe("Watchlist stale editing state (F-09)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("resets editingId and clears the form when the edited asset is deleted elsewhere", async () => {
    const asset: Asset = makeAsset({ id: 7, name: "lodash" });
    let currentList: Asset[] = [asset];
    listAssetsMock.mockImplementation(async () => currentList);

    const { queryClient } = renderWithClient(
      <WatchlistView onViewAsset={vi.fn()} />,
    );

    // Open the asset in the edit form.
    const editButtons = await screen.findAllByRole("button", {
      name: "Edit lodash",
    });
    fireEvent.click(editButtons[0]);
    const nameInput = screen.getByLabelText(/Package name/);
    await waitFor(() => expect(nameInput).toHaveValue("lodash"));
    expect(screen.getByText("Editing")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Save changes" }),
    ).toBeInTheDocument();

    // The asset disappears (deleted in another tab) and the list
    // refetches: the edit session must reset cleanly.
    currentList = [];
    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: ["assets"] });
    });

    await waitFor(() => expect(nameInput).toHaveValue(""));
    expect(screen.queryByText("Editing")).toBeNull();
    expect(
      screen.getByRole("button", { name: "Add asset" }),
    ).toBeInTheDocument();
  });

  it("resets editingId and clears the form when deleting the edited asset directly", async () => {
    const asset: Asset = makeAsset({ id: 7, name: "lodash" });
    let currentList: Asset[] = [asset];
    listAssetsMock.mockImplementation(async () => currentList);
    deleteAssetMock.mockImplementation(async () => {
      currentList = [];
    });

    renderWithClient(<WatchlistView onViewAsset={vi.fn()} />);

    fireEvent.click(
      (await screen.findAllByRole("button", { name: "Edit lodash" }))[0],
    );
    const nameInput = screen.getByLabelText(/Package name/);
    await waitFor(() => expect(nameInput).toHaveValue("lodash"));

    fireEvent.click(
      screen.getAllByRole("button", { name: "Delete lodash" })[0],
    );
    fireEvent.click(
      screen.getAllByRole("button", { name: "Confirm delete lodash" })[0],
    );

    await waitFor(() => expect(deleteAssetMock).toHaveBeenCalledWith(7));
    await waitFor(() => expect(nameInput).toHaveValue(""));
    expect(screen.queryByText("Editing")).toBeNull();
    expect(
      screen.getByRole("button", { name: "Add asset" }),
    ).toBeInTheDocument();
  });
});
