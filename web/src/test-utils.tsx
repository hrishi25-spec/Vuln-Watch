import type { ReactElement } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import type { Asset, Match, MatchDetail, Vulnerability } from "./api";

export function makeAsset(overrides: Partial<Asset> = {}): Asset {
  return {
    id: 7,
    name: "lodash",
    ecosystem: "npm",
    version: "4.17.20",
    notes: "",
    created_at: "2026-12-01T00:00:00.000Z",
    ...overrides,
  };
}

export function makeVulnerability(
  overrides: Partial<Vulnerability> = {},
): Vulnerability {
  return {
    id: "GHSA-aaaa-1111-2222",
    summary: "A test advisory summary",
    published: "2026-01-01T00:00:00.000Z",
    modified: "2026-01-02T00:00:00.000Z",
    severity: "HIGH",
    cvss_vector: null,
    in_kev: false,
    fixed_versions: ["4.17.21"],
    source: "osv",
    aliases: [],
    ...overrides,
  };
}

export function makeMatch(overrides: Partial<MatchDetail> = {}): MatchDetail {
  const asset = overrides.asset ?? makeAsset();
  const vulnerability = overrides.vulnerability ?? makeVulnerability();
  return {
    id: 11,
    asset_id: asset.id,
    vuln_id: vulnerability.id,
    status: "new",
    priority: "High",
    first_seen: "2026-12-01T00:00:00.000Z",
    asset,
    vulnerability,
    ...overrides,
  };
}

export function makePatchedMatch(match: MatchDetail): Match {
  return {
    id: match.id,
    asset_id: match.asset_id,
    vuln_id: match.vuln_id,
    status: match.status,
    priority: match.priority,
    first_seen: match.first_seen,
  };
}

export function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

/** Render with a fresh, retry-free QueryClient (the app's real client
 *  lives in main.tsx; tests must not inherit its 4xx-retry policy). */
export function renderWithClient(ui: ReactElement) {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });
  const utils = render(
    <QueryClientProvider client={queryClient}>{ui}</QueryClientProvider>,
  );
  return { queryClient, ...utils };
}
