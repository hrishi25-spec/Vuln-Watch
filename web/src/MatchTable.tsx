import { Fragment, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { errorMessage, patchMatchStatus } from "./api";
import type { MatchDetail, MatchStatus } from "./api";
import { formatDate, truncateMiddle } from "./format";
import {
  ChevronIcon,
  EcosystemBadge,
  ExternalLinkIcon,
  PriorityBadge,
  StatusBadge,
  SummaryText,
} from "./ui";

/**
 * The matches table (desktop) and card list (mobile) shared by Dashboard
 * and Asset detail.
 *
 * Security: every API-provided string is rendered as a plain React text
 * node (zero dangerouslySetInnerHTML). Links only emit for strict
 * CVE/GHSA patterns pointing to fixed https advisory hosts (VW-20).
 */

type PatchableStatus = Exclude<MatchStatus, "fixed">;

interface PatchVariables {
  id: number;
  status: PatchableStatus;
}

/**
 * PATCH-a-match mutation with per-row pending/error tracking (VW-09).
 */
function usePatchMatchStatus() {
  const queryClient = useQueryClient();
  const [errorsById, setErrorsById] = useState<Record<number, string>>({});
  const [pendingIds, setPendingIds] = useState<ReadonlySet<number>>(new Set());

  const mutation = useMutation({
    mutationFn: ({ id, status }: PatchVariables) => patchMatchStatus(id, status),
    // Returned so the mutation (and thus every row's pending state)
    // stays pending until the refreshed matches have landed.
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["matches"] }),
    onError: (err, variables) => {
      setErrorsById((prev) => ({ ...prev, [variables.id]: errorMessage(err) }));
    },
    // On the hook itself, NOT in mutate(): per-call mutateOptions are
    // overwritten when another row is clicked concurrently, which
    // used to strand the first row in pendingIds forever.
    onSettled: (_data, _err, variables) => {
      setPendingIds((prev) => {
        const next = new Set(prev);
        next.delete(variables.id);
        return next;
      });
    },
  });

  function patch(id: number, status: PatchableStatus) {
    setErrorsById((prev) => {
      const next = { ...prev };
      delete next[id];
      return next;
    });
    setPendingIds((prev) => new Set(prev).add(id));
    mutation.mutate({ id, status });
  }

  return {
    patch,
    errorsById,
    pendingIds,
  };
}

const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/;
const GHSA_PATTERN = /^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/i;

function VulnerabilityId({
  id,
  variant = "primary",
}: {
  id: string;
  variant?: "primary" | "alias";
}) {
  const linkProps = {
    target: "_blank",
    rel: "noopener noreferrer",
  } as const;

  const className =
    variant === "primary"
      ? "inline-flex items-center gap-1 font-mono text-sm font-semibold text-accent transition-colors hover:underline"
      : "inline-flex items-center gap-1 rounded border border-border bg-subtle px-1.5 py-0.5 font-mono text-[11px] font-medium text-accent transition-colors hover:border-border-strong hover:bg-accent-bg";

  if (CVE_PATTERN.test(id)) {
    return (
      <a
        className={className}
        href={`https://www.cve.org/CVERecord?id=${encodeURIComponent(id)}`}
        {...linkProps}
      >
        <span>{id}</span>
        <ExternalLinkIcon />
      </a>
    );
  }
  if (GHSA_PATTERN.test(id)) {
    return (
      <a
        className={className}
        href={`https://github.com/advisories/${encodeURIComponent(id)}`}
        {...linkProps}
      >
        <span>{id}</span>
        <ExternalLinkIcon />
      </a>
    );
  }
  return (
    <span
      className={
        variant === "primary"
          ? "font-mono text-sm font-semibold text-ink"
          : "rounded border border-border bg-subtle px-1.5 py-0.5 font-mono text-[11px] text-muted"
      }
    >
      {id}
    </span>
  );
}

/** First 2 aliases inline, then a "+N" chip; the full list is in the
 *  expanded advisory details (AdvisoryMetadata). */
function AliasChips({ aliases }: { aliases: string[] }) {
  const shown = aliases.slice(0, 2);
  const rest = aliases.slice(2);
  return (
    <>
      {shown.map((alias, i) => (
        <VulnerabilityId key={`${alias}-${i}`} id={alias} variant="alias" />
      ))}
      {rest.length > 0 && (
        <span
          title={rest.join(", ")}
          aria-label={`+${rest.length} more aliases: ${rest.join(", ")}`}
          className="inline-flex items-center rounded border border-border bg-subtle px-1.5 py-0.5 font-mono text-[11px] font-medium text-muted"
        >
          +{rest.length}
        </span>
      )}
    </>
  );
}

function FixedVersions({ versions }: { versions: string[] }) {
  if (versions.length === 0) {
    return <span className="text-xs text-muted">No fix listed</span>;
  }
  return (
    <div className="flex flex-wrap gap-1">
      {versions.map((version, index) => (
        <span
          key={`${version}-${index}`}
          title={version}
          aria-label={`Fixed version: ${version}`}
          className="inline-block whitespace-nowrap rounded border border-success-border bg-success-bg px-1.5 py-0.5 font-mono text-xs font-medium text-success"
        >
          {truncateMiddle(version)}
        </span>
      ))}
    </div>
  );
}

function KevPill() {
  return (
    <span
      className="inline-flex items-center gap-1 whitespace-nowrap rounded border border-danger-border bg-danger-bg px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wide text-danger"
      title="This vulnerability is in CISA's Known Exploited Vulnerabilities catalog"
      aria-label="KEV: this vulnerability is in CISA's Known Exploited Vulnerabilities catalog (actively exploited)"
    >
      CISA KEV
    </span>
  );
}

function AdvisoryMetadata({ match }: { match: MatchDetail }) {
  const { vulnerability } = match;
  return (
    <div className="grid gap-4 text-xs sm:grid-cols-2 lg:grid-cols-4">
      <div className="sm:col-span-2">
        <div className="font-medium uppercase tracking-wider text-muted">
          CVSS Vector
        </div>
        <div className="mt-1.5">
          {vulnerability.cvss_vector ? (
            <span className="inline-block break-all rounded-md border border-border bg-surface px-2.5 py-1 font-mono text-xs text-ink">
              {vulnerability.cvss_vector}
            </span>
          ) : (
            <span className="text-muted">Not provided by feed</span>
          )}
        </div>
      </div>
      <div>
        <div className="font-medium uppercase tracking-wider text-muted">
          Advisory Dates
        </div>
        <div className="mt-1 space-y-0.5 tabular-nums text-muted">
          <div>Published: {formatDate(vulnerability.published)}</div>
          <div>Modified: {formatDate(vulnerability.modified)}</div>
        </div>
      </div>
      <div>
        <div className="font-medium uppercase tracking-wider text-muted">
          Feed &amp; KEV
        </div>
        <div className="mt-1 space-y-0.5 text-muted">
          <div>
            Source:{" "}
            <span className="font-mono uppercase">{vulnerability.source}</span>
          </div>
          <div>
            CISA KEV:{" "}
            <span className={vulnerability.in_kev ? "font-semibold text-danger" : ""}>
              {vulnerability.in_kev ? "Yes (actively exploited)" : "No"}
            </span>
          </div>
        </div>
      </div>
      {vulnerability.aliases.length > 0 && (
        <div className="sm:col-span-2 lg:col-span-4">
          <div className="font-medium uppercase tracking-wider text-muted">
            Aliases
          </div>
          <div className="mt-1 flex flex-wrap gap-1.5">
            {vulnerability.aliases.map((alias, i) => (
              <VulnerabilityId
                key={`${alias}-${i}`}
                id={alias}
                variant="alias"
              />
            ))}
          </div>
        </div>
      )}
      {vulnerability.fixed_versions.length > 0 && (
        <div className="sm:col-span-2 lg:col-span-4">
          <div className="font-medium uppercase tracking-wider text-muted">
            All Fixed Versions
          </div>
          <div className="mt-1 flex flex-wrap gap-1.5">
            {vulnerability.fixed_versions.map((ver, i) => (
              <span
                key={`${ver}-${i}`}
                className="rounded border border-border bg-surface px-2 py-0.5 font-mono text-xs text-ink"
              >
                {ver}
              </span>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

const ROW_ACTIONS: ReadonlyArray<{
  label: string;
  status: PatchableStatus;
}> = [
  { label: "Acknowledge", status: "acknowledged" },
  { label: "Ignore", status: "ignored" },
  { label: "Reopen", status: "new" },
];

function RowActionButtons({
  match,
  rowPending,
  onPatch,
}: {
  match: MatchDetail;
  rowPending: boolean;
  onPatch: (id: number, status: PatchableStatus) => void;
}) {
  if (match.status === "fixed") {
    return (
      <span className="whitespace-nowrap text-xs font-medium text-muted">
        Resolved by sync
      </span>
    );
  }
  const availableActions = ROW_ACTIONS.filter((a) => a.status !== match.status);
  return (
    <div className="inline-flex flex-nowrap items-center divide-x divide-border overflow-hidden rounded-md border border-border bg-surface">
      {availableActions.map((action) => (
        <button
          key={action.status}
          type="button"
          aria-label={`${action.label} ${match.vulnerability.id}`}
          disabled={rowPending}
          className="whitespace-nowrap px-2.5 py-1.5 text-xs font-medium text-muted transition-colors hover:bg-subtle hover:text-ink disabled:cursor-not-allowed disabled:opacity-50"
          onClick={() => onPatch(match.id, action.status)}
        >
          {action.label}
        </button>
      ))}
    </div>
  );
}

export function MatchTable({
  matches,
  showAsset = true,
}: {
  matches: MatchDetail[];
  showAsset?: boolean;
}) {
  const { patch, pendingIds, errorsById } = usePatchMatchStatus();
  const [expandedIds, setExpandedIds] = useState<ReadonlySet<number>>(new Set());

  function toggleExpanded(id: number) {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  }

  const columnCount = showAsset ? 7 : 6;

  return (
    <div className="overflow-hidden rounded-lg border border-border bg-surface">
      {/* Desktop table (md+) */}
      <div className="hidden overflow-x-auto lg:block">
        <table className="w-full border-collapse text-left text-sm">
          <thead>
            <tr className="border-b border-border bg-subtle text-[11px] font-semibold uppercase tracking-wider text-muted">
              <th scope="col" className="py-3 pl-4 pr-4">
                Advisory
              </th>
              <th scope="col" className="py-3 pr-4">
                Priority
              </th>
              <th scope="col" className="py-3 pr-4">
                Status
              </th>
              <th scope="col" className="py-3 pr-4">
                Fixed in
              </th>
              {showAsset && (
                <th scope="col" className="py-3 pr-4">
                  Asset
                </th>
              )}
              <th scope="col" className="hidden whitespace-nowrap py-3 pr-4 xl:table-cell">
                First seen
              </th>
              <th
                scope="col"
                className="sticky right-0 bg-subtle py-3 pl-3 pr-4 text-right"
              >
                Actions
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {matches.map((match) => {
              const rowPending = pendingIds.has(match.id);
              const rowError = errorsById[match.id];
              const isExpanded = expandedIds.has(match.id);
              return (
                <Fragment key={match.id}>
                  <tr className="group align-top transition-colors hover:bg-subtle">
                    <td className="max-w-[420px] min-w-[220px] py-3.5 pl-4 pr-4">
                      <div className="flex gap-1.5">
                        <button
                          type="button"
                          aria-expanded={isExpanded}
                          aria-label={`Inspect advisory details for ${match.vulnerability.id}`}
                          onClick={() => toggleExpanded(match.id)}
                          className="-ml-1 mt-0.5 inline-flex h-6 w-6 shrink-0 items-center justify-center rounded text-muted transition-colors hover:bg-border hover:text-ink"
                        >
                          <ChevronIcon expanded={isExpanded} />
                        </button>
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <VulnerabilityId id={match.vulnerability.id} />
                            {match.vulnerability.in_kev && <KevPill />}
                            <AliasChips aliases={match.vulnerability.aliases} />
                          </div>
                          <p
                            className={`mt-1.5 text-[13px] leading-relaxed text-muted ${!isExpanded ? "line-clamp-2" : ""}`}
                          >
                            <SummaryText text={match.vulnerability.summary} />
                          </p>
                        </div>
                      </div>
                    </td>

                    <td className="whitespace-nowrap py-3.5 pr-4">
                      <PriorityBadge priority={match.priority} />
                      {match.vulnerability.severity && (
                        <div className="mt-1.5 font-mono text-[11px] text-muted">
                          Feed: {match.vulnerability.severity}
                        </div>
                      )}
                    </td>

                    <td className="whitespace-nowrap py-3.5 pr-4">
                      <StatusBadge status={match.status} />
                    </td>

                    <td className="py-3.5 pr-4">
                      <FixedVersions versions={match.vulnerability.fixed_versions} />
                    </td>

                    {showAsset && (
                      <td className="py-3.5 pr-4">
                        <div className="max-w-[200px] min-w-0">
                          <div
                            className="truncate text-[13px] font-medium text-ink"
                            title={match.asset.name}
                          >
                            {match.asset.name}
                          </div>
                          <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                            <EcosystemBadge ecosystem={match.asset.ecosystem} />
                            <span
                              className="font-mono text-xs text-muted"
                              title={match.asset.version}
                            >
                              {truncateMiddle(match.asset.version)}
                            </span>
                          </div>
                        </div>
                      </td>
                    )}

                    <td className="hidden whitespace-nowrap py-3.5 pr-4 text-xs tabular-nums text-muted xl:table-cell">
                      {formatDate(match.first_seen)}
                    </td>

                    <td className="sticky right-0 bg-surface py-3.5 pl-3 pr-4 text-right transition-colors group-hover:bg-subtle">
                      <div className="inline-flex justify-end">
                        <RowActionButtons
                          match={match}
                          rowPending={rowPending}
                          onPatch={patch}
                        />
                      </div>
                    </td>
                  </tr>

                  {isExpanded && (
                    <tr className="bg-subtle">
                      <td
                        colSpan={columnCount}
                        className="border-t border-border/70 px-6 py-4"
                      >
                        <AdvisoryMetadata match={match} />
                      </td>
                    </tr>
                  )}

                  {rowError !== undefined && match.status !== "fixed" && (
                    <tr>
                      <td
                        colSpan={columnCount}
                        role="alert"
                        className="border-t border-danger-border bg-danger-bg px-4 py-2 text-xs font-medium text-danger"
                      >
                        {rowError}
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Card list (< lg): zero horizontal scroll, all fields accessible */}
      <div className="divide-y divide-border lg:hidden">
        {matches.map((match) => {
          const rowPending = pendingIds.has(match.id);
          const rowError = errorsById[match.id];
          const isExpanded = expandedIds.has(match.id);
          return (
            <article key={match.id} className="space-y-3 p-4">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <VulnerabilityId id={match.vulnerability.id} />
                  {match.vulnerability.in_kev && <KevPill />}
                </div>
                <div className="flex items-center gap-1.5">
                  <PriorityBadge priority={match.priority} />
                  <StatusBadge status={match.status} />
                </div>
              </div>

              {match.vulnerability.aliases.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5">
                  <AliasChips aliases={match.vulnerability.aliases} />
                </div>
              )}

              <p className="text-sm leading-relaxed text-muted">
                <SummaryText text={match.vulnerability.summary} />
              </p>

              <div className="grid grid-cols-2 gap-3 rounded-lg bg-subtle p-3 text-xs">
                {showAsset && (
                  <div className="min-w-0">
                    <div className="font-medium text-muted">Asset</div>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5 font-medium text-ink">
                      <span className="min-w-0 break-all">{match.asset.name}</span>
                      <EcosystemBadge ecosystem={match.asset.ecosystem} />
                      <span
                        className="font-mono text-muted"
                        title={match.asset.version}
                      >
                        {truncateMiddle(match.asset.version)}
                      </span>
                    </div>
                  </div>
                )}
                <div>
                  <div className="font-medium text-muted">Fixed in</div>
                  <div className="mt-1">
                    <FixedVersions versions={match.vulnerability.fixed_versions} />
                  </div>
                </div>
                <div>
                  <div className="font-medium text-muted">Feed severity</div>
                  <div className="mt-0.5 font-mono uppercase text-ink">
                    {match.vulnerability.severity ?? "—"}
                  </div>
                </div>
                <div>
                  <div className="font-medium text-muted">First seen</div>
                  <div className="mt-0.5 tabular-nums text-ink">
                    {formatDate(match.first_seen)}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <button
                  type="button"
                  aria-expanded={isExpanded}
                  onClick={() => toggleExpanded(match.id)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-muted hover:text-ink"
                >
                  <ChevronIcon expanded={isExpanded} />
                  <span>{isExpanded ? "Hide details" : "Advisory details"}</span>
                </button>
                <RowActionButtons
                  match={match}
                  rowPending={rowPending}
                  onPatch={patch}
                />
              </div>

              {isExpanded && (
                <div className="rounded-lg border border-border bg-subtle p-3">
                  <AdvisoryMetadata match={match} />
                </div>
              )}

              {rowError !== undefined && match.status !== "fixed" && (
                <p
                  role="alert"
                  className="rounded-md border border-danger-border bg-danger-bg px-3 py-1.5 text-xs font-medium text-danger"
                >
                  {rowError}
                </p>
              )}
            </article>
          );
        })}
      </div>
    </div>
  );
}
