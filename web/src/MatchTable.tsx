import { Fragment, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { errorMessage, patchMatchStatus } from "./api";
import type { MatchDetail, MatchStatus, Priority } from "./api";
import { formatDate, truncateMiddle } from "./format";

/**
 * The matches table shared by Dashboard and Asset detail.
 *
 * New React ideas in this file:
 * - *Lifting state up*: the "which row is saving / which row errored"
 *   state is owned here (the parent of all rows) because the *table*
 *   is what needs to coordinate disabling one row's buttons. Rows
 *   themselves stay dumb: they get values + callbacks as props.
 * - *Custom hooks*: `usePatchMatchStatus` bundles the mutation +
 *   error bookkeeping so each view gets correct behaviour by
 *   calling one hook, instead of copy-pasting mutation code.
 * - *Conditional rendering*: badges, the KEV marker, action buttons
 *   (hidden on fixed rows), and per-row error strips only exist in
 *   the markup when their condition is true.
 *
 * Security: every API-provided string is rendered as a plain React
 * text node (React escapes it — there is no raw-HTML rendering
 * anywhere, no dangerouslySetInnerHTML). The only links are built
 * from ids matching strict CVE/GHSA patterns, to fixed https hosts.
 */

const PRIORITY_BADGE_CLASSES: Record<Priority, string> = {
  Critical: "bg-red-600 text-white",
  // VW-16: orange-700 = 5.18:1 with white (orange-500 was 2.80:1, below AA).
  High: "bg-orange-700 text-white",
  UpdateNow: "bg-amber-400 text-neutral-900",
  Low: "bg-neutral-200 text-neutral-800",
};

const STATUS_BADGE_CLASSES: Record<MatchStatus, string> = {
  new: "bg-blue-100 text-blue-900",
  acknowledged: "bg-yellow-100 text-yellow-900",
  ignored: "bg-neutral-200 text-neutral-600",
  fixed: "bg-green-100 text-green-900",
};

type PatchableStatus = Exclude<MatchStatus, "fixed">;

interface PatchVariables {
  id: number;
  status: PatchableStatus;
}

/**
 * The PATCH-a-match mutation, with per-row pending/error tracking.
 * `pendingIds` is the SET of row ids with a request in flight —
 * each row's buttons disable independently (VW-09: a single shared
 * mutation's `variables` would flip to the latest click and
 * re-enable the earlier row mid-flight). Errors are kept per row
 * id and cleared the next time that row is acted on.
 */
function usePatchMatchStatus() {
  const queryClient = useQueryClient();
  const [errorsById, setErrorsById] = useState<Record<number, string>>({});
  const [pendingIds, setPendingIds] = useState<ReadonlySet<number>>(new Set());

  const mutation = useMutation({
    mutationFn: ({ id, status }: PatchVariables) => patchMatchStatus(id, status),
    onSuccess: () => {
      // Matches changed: refetch every matches query (dashboard
      // filters and asset-detail queries all start with ["matches"]).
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

function PriorityBadge({ priority }: { priority: Priority }) {
  return (
    <span
      className={`inline-block rounded px-2 py-0.5 text-xs font-semibold ${PRIORITY_BADGE_CLASSES[priority]}`}
    >
      {priority}
    </span>
  );
}

function StatusBadge({ status }: { status: MatchStatus }) {
  return (
    <span
      className={`inline-block rounded px-2 py-0.5 text-xs font-semibold ${STATUS_BADGE_CLASSES[status]}`}
    >
      {status}
    </span>
  );
}

// Strict full-string id patterns (same shapes the server validates
// for CVEs). Anything else renders as plain text — feed-provided
// strings are never interpolated into an href unchecked.
const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/;
const GHSA_PATTERN = /^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/i;

function VulnerabilityId({ id }: { id: string }) {
  const linkProps = {
    target: "_blank",
    rel: "noopener noreferrer",
  } as const;
  if (CVE_PATTERN.test(id)) {
    return (
      <a
        className="font-mono text-blue-700 underline"
        href={`https://www.cve.org/CVERecord?id=${encodeURIComponent(id)}`}
        {...linkProps}
      >
        {id}
      </a>
    );
  }
  if (GHSA_PATTERN.test(id)) {
    return (
      <a
        className="font-mono text-blue-700 underline"
        href={`https://github.com/advisories/${encodeURIComponent(id)}`}
        {...linkProps}
      >
        {id}
      </a>
    );
  }
  return <span className="font-mono">{id}</span>;
}

function FixedVersions({ versions }: { versions: string[] }) {
  if (versions.length === 0) return <span>—</span>;
  return (
    <span className="font-mono text-xs">
      {versions.map((version, index) => (
        <Fragment key={`${version}-${index}`}>
          {index > 0 && ", "}
          {/* Full value reachable without a mouse (VW-17): focusable,
              with the complete, untruncated version as its label. */}
          <span
            tabIndex={0}
            title={version}
            aria-label={`Fixed version: ${version}`}
          >
            {truncateMiddle(version)}
          </span>
        </Fragment>
      ))}
    </span>
  );
}

const ROW_ACTIONS: ReadonlyArray<{ label: string; status: PatchableStatus }> = [
  { label: "Acknowledge", status: "acknowledged" },
  { label: "Ignore", status: "ignored" },
  { label: "Reopen", status: "new" },
];

export function MatchTable({ matches }: { matches: MatchDetail[] }) {
  const { patch, pendingIds, errorsById } = usePatchMatchStatus();

  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-left text-sm">
        <thead>
          <tr className="border-b border-neutral-300">
            <th scope="col" className="py-2 pr-4">Vulnerability</th>
            <th scope="col" className="py-2 pr-4">Priority</th>
            <th scope="col" className="py-2 pr-4">Status</th>
            {/* VW-18: Severity/Aliases hidden on narrow screens; Actions
                stays visible (sticky) instead of scrolling off. */}
            <th scope="col" className="hidden py-2 pr-4 md:table-cell">Severity</th>
            <th scope="col" className="hidden py-2 pr-4 md:table-cell">Aliases</th>
            <th scope="col" className="py-2 pr-4">Fixed versions</th>
            <th scope="col" className="py-2 pr-4">Asset</th>
            <th scope="col" className="py-2 pr-4">First seen</th>
            <th scope="col" className="sticky right-0 bg-white py-2">Actions</th>
          </tr>
        </thead>
        <tbody>
          {matches.map((match) => {
            const isFixed = match.status === "fixed";
            const rowPending = pendingIds.has(match.id);
            const rowError = errorsById[match.id];
            return (
              // A Fragment lets one match render TWO <tr>s (the row
              // plus its optional error strip) under a single key.
              <Fragment key={match.id}>
                <tr className="border-b border-neutral-200 align-top">
                  <td className="py-2 pr-4">
                    <VulnerabilityId id={match.vulnerability.id} />
                    <div className="mt-0.5 text-neutral-700">
                      {match.vulnerability.summary || "—"}
                    </div>
                    {match.vulnerability.in_kev && (
                      <span
                        tabIndex={0}
                        className="mt-1 inline-block rounded bg-red-700 px-1.5 py-0.5 text-[11px] font-bold text-white"
                        title="This vulnerability is in CISA's Known Exploited Vulnerabilities catalog"
                        aria-label="KEV: this vulnerability is in CISA's Known Exploited Vulnerabilities catalog (actively exploited)"
                      >
                        KEV
                      </span>
                    )}
                  </td>
                  <td className="py-2 pr-4">
                    <PriorityBadge priority={match.priority} />
                  </td>
                  <td className="py-2 pr-4">
                    <StatusBadge status={match.status} />
                  </td>
                  <td className="hidden py-2 pr-4 md:table-cell">{match.vulnerability.severity ?? "—"}</td>
                  <td className="hidden py-2 pr-4 font-mono text-xs md:table-cell">
                    {match.vulnerability.aliases.length > 0
                      ? // VW-20: aliases link out too, through the same
                        // strict CVE/GHSA patterns as the primary id.
                        match.vulnerability.aliases.map((alias, i) => (
                          <Fragment key={`${alias}-${i}`}>
                            {i > 0 && ", "}
                            <VulnerabilityId id={alias} />
                          </Fragment>
                        ))
                      : "—"}
                  </td>
                  <td className="py-2 pr-4">
                    <FixedVersions versions={match.vulnerability.fixed_versions} />
                  </td>
                  <td className="py-2 pr-4">
                    {match.asset.name}{" "}
                    <span className="text-neutral-500">
                      ({match.asset.ecosystem} {match.asset.version})
                    </span>
                  </td>
                  <td className="py-2 pr-4">{formatDate(match.first_seen)}</td>
                  <td className="sticky right-0 bg-white py-2">
                    {isFixed ? (
                      <span className="text-neutral-400">—</span>
                    ) : (
                      <div className="flex gap-1">
                        {ROW_ACTIONS.map((action) => (
                          <button
                            key={action.status}
                            type="button"
                            aria-label={`${action.label} ${match.vulnerability.id}`}
                            disabled={rowPending}
                            className="rounded border border-neutral-300 px-2 py-1 text-xs disabled:opacity-50"
                            onClick={() => patch(match.id, action.status)}
                          >
                            {action.label}
                          </button>
                        ))}
                      </div>
                    )}
                  </td>
                </tr>
                {rowError !== undefined && (
                  <tr>
                    <td
                      colSpan={9}
                      role="alert"
                      className="bg-red-50 px-2 py-1 text-xs text-red-800"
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
  );
}
