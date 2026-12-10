/**
 * Typed API layer: every call to the Rust server goes through here.
 *
 * The types below mirror the JSON shapes frozen in Step 8 (see the
 * root README "API" section) — field names must not drift from
 * `MatchDetail`/enums on the server. Components import these
 * functions and types instead of calling `fetch` themselves, so
 * error handling and headers live in exactly one place.
 */

export type Ecosystem = "PyPI" | "npm" | "crates.io" | "Go";

export type Priority = "Critical" | "High" | "UpdateNow" | "Low";

export type MatchStatus = "new" | "acknowledged" | "ignored" | "fixed";

export interface Asset {
  id: number;
  name: string;
  ecosystem: Ecosystem;
  version: string;
  notes: string;
  created_at: string;
}

/** What you send to create/update an asset: an Asset minus server fields. */
export interface NewAssetInput {
  name: string;
  ecosystem: Ecosystem;
  version: string;
  notes: string;
}

export interface Vulnerability {
  id: string;
  summary: string;
  published: string | null;
  modified: string | null;
  severity: string | null;
  cvss_vector: string | null;
  in_kev: boolean;
  fixed_versions: string[];
  source: string;
  aliases: string[];
}

/** One match joined with its asset and vulnerability (server's MatchDetail). */
export interface MatchDetail {
  id: number;
  asset_id: number;
  vuln_id: string;
  status: MatchStatus;
  priority: Priority;
  first_seen: string;
  asset: Asset;
  vulnerability: Vulnerability;
}

/** The match row returned by PATCH /api/matches/{id}. */
export interface Match {
  id: number;
  asset_id: number;
  vuln_id: string;
  status: MatchStatus;
  priority: Priority;
  first_seen: string;
}

export interface SyncReport {
  assets_ok: number;
  assets_failed: number;
  new_matches: number;
  newly_fixed: number;
  skipped_records: number;
  kev_warning: string | null;
  errors: string[];
}

/** Server errors are always `{"error": "..."}` — see the server's ApiError. */
interface ErrorBody {
  error: string;
}

/**
 * An error from the API, carrying the HTTP status so callers can
 * distinguish e.g. 409 conflicts from 400 validation problems.
 * `message` is the server's error string (safe to show the user —
 * the server never puts driver details or paths in it).
 */
export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

/**
 * One fetch with our rules baked in:
 * - any request WITH a body sends `Content-Type: application/json`
 *   (the server rejects other types with 415);
 * - non-2xx responses parse the `{"error": ...}` body and throw an
 *   ApiError carrying that message;
 * - a 409 from POST /api/sync always surfaces as
 *   "a sync is already running";
 * - a network-level failure (server down) becomes an ApiError with
 *   status 0 and an explanation, instead of fetch's TypeError.
 */
async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  const hasBody = init?.body !== undefined && init?.body !== null;
  if (hasBody) {
    headers.set("Content-Type", "application/json");
  }

  let response: Response;
  try {
    response = await fetch(path, { ...init, headers });
  } catch {
    throw new ApiError(0, "Could not reach the server. Is the backend running?");
  }

  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const body = (await response.json()) as Partial<ErrorBody>;
      if (typeof body.error === "string" && body.error !== "") {
        message = body.error;
      }
    } catch {
      // Non-JSON error body (e.g. a proxy error page): keep the generic message.
    }
    if (path === "/api/sync" && response.status === 409) {
      message = "a sync is already running";
    }
    throw new ApiError(response.status, message);
  }

  if (response.status === 204) {
    // No Content (DELETE): nothing to parse.
    return undefined as T;
  }
  return (await response.json()) as T;
}

/**
 * Human-readable message for anything a mutation/query throws:
 * our ApiError's server-provided message, or a safe fallback.
 * (The raw thrown value might be a TypeError etc. — never render
 * that to the user.)
 */
export function errorMessage(err: unknown): string {
  return err instanceof ApiError
    ? err.message
    : "Something went wrong. Please try again.";
}

function jsonInit(method: string, payload: unknown): RequestInit {
  return { method, body: JSON.stringify(payload) };
}

// ---------------------------------------------------------------------
// Assets
// ---------------------------------------------------------------------

export function listAssets(signal?: AbortSignal): Promise<Asset[]> {
  return request<Asset[]>("/api/assets", { signal });
}

export function createAsset(input: NewAssetInput): Promise<Asset> {
  return request<Asset>("/api/assets", jsonInit("POST", input));
}

export function updateAsset(id: number, input: NewAssetInput): Promise<Asset> {
  return request<Asset>(`/api/assets/${id}`, jsonInit("PUT", input));
}

export function deleteAsset(id: number): Promise<void> {
  return request<void>(`/api/assets/${id}`, { method: "DELETE" });
}

// ---------------------------------------------------------------------
// Matches + sync
// ---------------------------------------------------------------------

export interface ListMatchesParams {
  /**
   * Exact status to filter by, or "all" for every status (VW-10).
   * Omit for the server's default (active only).
   */
  status?: MatchStatus | "all";
  asset_id?: number;
}

export function listMatches(
  params: ListMatchesParams = {},
  signal?: AbortSignal,
): Promise<MatchDetail[]> {
  const query = new URLSearchParams();
  if (params.status !== undefined) query.set("status", params.status);
  if (params.asset_id !== undefined) query.set("asset_id", String(params.asset_id));
  const suffix = query.toString();
  return request<MatchDetail[]>(
    suffix ? `/api/matches?${suffix}` : "/api/matches",
    { signal },
  );
}

export function listAssetMatches(
  assetId: number,
  signal?: AbortSignal,
): Promise<MatchDetail[]> {
  return request<MatchDetail[]>(`/api/assets/${assetId}/matches`, { signal });
}

/**
 * Set a match's status. The parameter type deliberately excludes
 * "fixed" — only sync may set that, and TypeScript enforces it here
 * at compile time (the server also rejects it with 400).
 */
export function patchMatchStatus(
  id: number,
  status: Exclude<MatchStatus, "fixed">,
): Promise<Match> {
  return request<Match>(`/api/matches/${id}`, jsonInit("PATCH", { status }));
}

export function sync(): Promise<SyncReport> {
  // The `{}` body exists solely so request() sends
  // `Content-Type: application/json`: the server requires it on sync
  // too (VW-01), which is what stops a cross-site simple request from
  // triggering a sync. The server ignores the body's contents.
  return request<SyncReport>("/api/sync", jsonInit("POST", {}));
}
