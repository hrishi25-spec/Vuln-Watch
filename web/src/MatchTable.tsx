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
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["matches"] });
    },
    onError: (err, variables) => {
      setErrorsById((prev) => ({ ...prev, [variables.id]: errorMessage(err) }));
    },
  });

  function patch(id: number, status: PatchableStatus) {
    setErrorsById((prev) => {
      const next = { ...prev };
      delete next[id];
      return next;
    });
    setPendingIds((prev) => new Set(prev).add(id));
    mutation.mutate(
      { id, status },
      {
        onSettled: (_data, _err, variables) => {
          setPendingIds((prev) => {
            const next = new Set(prev);
            next.delete(variables.id);
            return next;
          });
        },
      },
    );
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
      ? "inline-flex items-center gap-1 font-mono text-sm font-semibold text-blue-700 transition-colors hover:text-blue-900 hover:underline"
      : "inline-flex items-center gap-1 rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[11px] font-medium text-blue-700 transition-colors hover:border-blue-300 hover:bg-blue-50";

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
          ? "font-mono text-sm font-semibold text-slate-900"
          : "rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[11px] text-slate-700"
      }
    >
      {id}
    </span>
  );
}

function FixedVersions({ versions }: { versions: string[] }) {
  if (versions.length === 0) {
    return <span className="text-xs text-slate-400">No fix listed</span>;
  }
  return (
    <div className="flex flex-wrap gap-1">
      {versions.map((version, index) => (
        <span
          key={`${version}-${index}`}
          tabIndex={0}
          title={version}
          aria-label={`Fixed version: ${version}`}
          className="inline-block whitespace-nowrap rounded border border-emerald-200 bg-emerald-50/80 px-1.5 py-0.5 font-mono text-xs font-medium text-emerald-900"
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
      tabIndex={0}
      className="inline-flex items-center gap-1 whitespace-nowrap rounded border border-red-300 bg-red-100 px-1.5 py-0.5 text-[11px] font-bold tracking-wide text-red-900"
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
        <div className="font-medium uppercase tracking-wider text-slate-500">
          CVSS Vector
        </div>
        <div className="mt-1.5">
          {vulnerability.cvss_vector ? (
            <span className="inline-block break-all rounded-md border border-slate-200 bg-white px-2.5 py-1 font-mono text-xs text-slate-800">
              {vulnerability.cvss_vector}
            </span>
          ) : (
            <span className="text-slate-500">Not provided by feed</span>
          )}
        </div>
      </div>
      <div>
        <div className="font-medium uppercase tracking-wider text-slate-500">
          Advisory Dates
        </div>
        <div className="mt-1 space-y-0.5 tabular-nums text-slate-700">
          <div>Published: {formatDate(vulnerability.published)}</div>
          <div>Modified: {formatDate(vulnerability.modified)}</div>
        </div>
      </div>
      <div>
        <div className="font-medium uppercase tracking-wider text-slate-500">
          Feed &amp; KEV
        </div>
        <div className="mt-1 space-y-0.5 text-slate-700">
          <div>
            Source:{" "}
            <span className="font-mono uppercase">{vulnerability.source}</span>
          </div>
          <div>
            CISA KEV:{" "}
            <span className={vulnerability.in_kev ? "font-semibold text-red-800" : ""}>
              {vulnerability.in_kev ? "Yes (actively exploited)" : "No"}
            </span>
          </div>
        </div>
      </div>
      {vulnerability.fixed_versions.length > 0 && (
        <div className="sm:col-span-2 lg:col-span-4">
          <div className="font-medium uppercase tracking-wider text-slate-500">
            All Fixed Versions
          </div>
          <div className="mt-1 flex flex-wrap gap-1.5">
            {vulnerability.fixed_versions.map((ver, i) => (
              <span
                key={`${ver}-${i}`}
                className="rounded border border-slate-200 bg-white px-2 py-0.5 font-mono text-xs text-slate-800"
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
  className: string;
}> = [
  {
    label: "Acknowledge",
    status: "acknowledged",
    className:
      "border-slate-300 bg-white text-slate-700 hover:border-indigo-300 hover:bg-indigo-50 hover:text-indigo-800",
  },
  {
    label: "Ignore",
    status: "ignored",
    className:
      "border-slate-200 bg-slate-50 text-slate-600 hover:border-slate-300 hover:bg-slate-100 hover:text-slate-900",
  },
  {
    label: "Reopen",
    status: "new",
    className:
      "border-slate-300 bg-white text-slate-700 hover:border-sky-300 hover:bg-sky-50 hover:text-sky-800",
  },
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
      <span className="whitespace-nowrap text-xs font-medium text-slate-400">
        Resolved by sync
      </span>
    );
  }
  const availableActions = ROW_ACTIONS.filter((a) => a.status !== match.status);
  return (
    <div className="flex flex-nowrap items-center gap-1.5">
      {availableActions.map((action) => (
        <button
          key={action.status}
          type="button"
          aria-label={`${action.label} ${match.vulnerability.id}`}
          disabled={rowPending}
          className={`whitespace-nowrap rounded-md border px-2.5 py-1 text-xs font-medium shadow-2xs transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${action.className}`}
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
    <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-xs">
      {/* Desktop table (md+) */}
      <div className="hidden overflow-x-auto md:block">
        <table className="w-full border-collapse text-left text-sm">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50/90 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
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
              <th scope="col" className="hidden py-3 pr-4 lg:table-cell">
                First seen
              </th>
              <th
                scope="col"
                className="sticky right-0 bg-slate-50/95 py-3 pl-3 pr-4 text-right"
              >
                Actions
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200/80">
            {matches.map((match) => {
              const rowPending = pendingIds.has(match.id);
              const rowError = errorsById[match.id];
              const isExpanded = expandedIds.has(match.id);
              return (
                <Fragment key={match.id}>
                  <tr className="group align-top transition-colors hover:bg-slate-50/70">
                    <td className="min-w-[280px] py-3.5 pl-4 pr-4">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          aria-expanded={isExpanded}
                          aria-label={`Inspect advisory details for ${match.vulnerability.id}`}
                          onClick={() => toggleExpanded(match.id)}
                          className="-ml-1 inline-flex h-6 w-6 items-center justify-center rounded text-slate-400 transition-colors hover:bg-slate-200/70 hover:text-slate-700"
                        >
                          <ChevronIcon expanded={isExpanded} />
                        </button>
                        <VulnerabilityId id={match.vulnerability.id} />
                        {match.vulnerability.in_kev && <KevPill />}
                        {match.vulnerability.aliases.map((alias, i) => (
                          <VulnerabilityId
                            key={`${alias}-${i}`}
                            id={alias}
                            variant="alias"
                          />
                        ))}
                      </div>
                      <p className="mt-1.5 pl-5 text-[13px] leading-relaxed text-slate-600">
                        <SummaryText text={match.vulnerability.summary} />
                      </p>
                    </td>

                    <td className="whitespace-nowrap py-3.5 pr-4">
                      <PriorityBadge priority={match.priority} />
                      {match.vulnerability.severity && (
                        <div className="mt-1.5 font-mono text-[11px] uppercase tracking-wide text-slate-500">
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
                      <td className="whitespace-nowrap py-3.5 pr-4">
                        <div className="font-medium text-slate-900">
                          {match.asset.name}
                        </div>
                        <div className="mt-1 flex items-center gap-1.5">
                          <EcosystemBadge ecosystem={match.asset.ecosystem} />
                          <span className="font-mono text-xs text-slate-600">
                            {match.asset.version}
                          </span>
                        </div>
                      </td>
                    )}

                    <td className="hidden whitespace-nowrap py-3.5 pr-4 font-mono text-xs tabular-nums text-slate-500 lg:table-cell">
                      {formatDate(match.first_seen)}
                    </td>

                    <td className="sticky right-0 bg-white py-3.5 pl-3 pr-4 text-right transition-colors group-hover:bg-slate-50/90">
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
                    <tr className="bg-slate-50/80">
                      <td
                        colSpan={columnCount}
                        className="border-t border-slate-200/70 px-6 py-4"
                      >
                        <AdvisoryMetadata match={match} />
                      </td>
                    </tr>
                  )}

                  {rowError !== undefined && (
                    <tr>
                      <td
                        colSpan={columnCount}
                        role="alert"
                        className="border-t border-red-200 bg-red-50 px-4 py-2 text-xs font-medium text-red-800"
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

      {/* Mobile card list (< md): zero horizontal scroll, all fields accessible */}
      <div className="divide-y divide-slate-200 md:hidden">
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
                  {match.vulnerability.aliases.map((alias, i) => (
                    <VulnerabilityId
                      key={`${alias}-${i}`}
                      id={alias}
                      variant="alias"
                    />
                  ))}
                </div>
              )}

              <p className="text-sm leading-relaxed text-slate-700">
                <SummaryText text={match.vulnerability.summary} />
              </p>

              <div className="grid grid-cols-2 gap-3 rounded-lg bg-slate-50 p-3 text-xs">
                {showAsset && (
                  <div>
                    <div className="font-medium text-slate-500">Asset</div>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5 font-medium text-slate-900">
                      <span>{match.asset.name}</span>
                      <EcosystemBadge ecosystem={match.asset.ecosystem} />
                      <span className="font-mono text-slate-600">
                        {match.asset.version}
                      </span>
                    </div>
                  </div>
                )}
                <div>
                  <div className="font-medium text-slate-500">Fixed in</div>
                  <div className="mt-1">
                    <FixedVersions versions={match.vulnerability.fixed_versions} />
                  </div>
                </div>
                <div>
                  <div className="font-medium text-slate-500">Feed severity</div>
                  <div className="mt-0.5 font-mono uppercase text-slate-800">
                    {match.vulnerability.severity ?? "—"}
                  </div>
                </div>
                <div>
                  <div className="font-medium text-slate-500">First seen</div>
                  <div className="mt-0.5 font-mono tabular-nums text-slate-700">
                    {formatDate(match.first_seen)}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <button
                  type="button"
                  aria-expanded={isExpanded}
                  onClick={() => toggleExpanded(match.id)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 hover:text-slate-900"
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
                <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
                  <AdvisoryMetadata match={match} />
                </div>
              )}

              {rowError !== undefined && (
                <p
                  role="alert"
                  className="rounded-md border border-red-200 bg-red-50 px-3 py-1.5 text-xs font-medium text-red-800"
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
