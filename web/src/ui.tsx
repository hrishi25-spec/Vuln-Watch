import { Fragment } from "react";
import type { Ecosystem, MatchStatus, Priority } from "./api";
import { formatPriorityLabel, formatStatusLabel } from "./format";

const PRIORITY_BADGE_CLASSES: Record<Priority, string> = {
  Critical: "bg-red-700 text-white border border-red-800",
  // VW-16: >= 4.5:1 AA contrast across all priority badges.
  High: "bg-orange-100 text-orange-900 border border-orange-300",
  UpdateNow: "bg-amber-100 text-amber-900 border border-amber-300",
  Low: "bg-slate-100 text-slate-700 border border-slate-300",
};

const PRIORITY_DOT_CLASSES: Record<Priority, string> = {
  Critical: "bg-red-200",
  High: "bg-orange-600",
  UpdateNow: "bg-amber-600",
  Low: "bg-slate-400",
};

const STATUS_BADGE_CLASSES: Record<MatchStatus, string> = {
  new: "bg-sky-50 text-sky-900 border border-sky-200",
  acknowledged: "bg-indigo-50 text-indigo-900 border border-indigo-200",
  ignored: "bg-slate-100 text-slate-700 border border-slate-200",
  fixed: "bg-emerald-50 text-emerald-900 border border-emerald-200",
};

const STATUS_DOT_CLASSES: Record<MatchStatus, string> = {
  new: "bg-sky-600",
  acknowledged: "bg-indigo-600",
  ignored: "bg-slate-400",
  fixed: "bg-emerald-600",
};

const ECOSYSTEM_BADGE_CLASSES: Record<Ecosystem, string> = {
  npm: "bg-rose-50 text-rose-900 border border-rose-200",
  PyPI: "bg-sky-50 text-sky-900 border border-sky-200",
  "crates.io": "bg-amber-50 text-amber-900 border border-amber-200",
  Go: "bg-teal-50 text-teal-900 border border-teal-200",
};

export function BrandMark() {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 32 32"
      className="h-8 w-8 shrink-0"
      fill="none"
    >
      <rect width="32" height="32" rx="8" fill="#172554" />
      <rect
        x="0.5"
        y="0.5"
        width="31"
        height="31"
        rx="7.5"
        stroke="#334155"
      />
      <path
        d="M16 6.25L23.75 9.65V15.6C23.75 20.5 20.45 24.75 16 26.15C11.55 24.75 8.25 20.5 8.25 15.6V9.65L16 6.25Z"
        stroke="#94A3B8"
        strokeWidth="1.75"
        strokeLinejoin="round"
      />
      <circle cx="16" cy="15.75" r="3" fill="#EF4444" />
      <circle cx="16" cy="15.75" r="5.5" stroke="#EF4444" strokeOpacity="0.4" />
    </svg>
  );
}

export function PriorityBadge({ priority }: { priority: Priority }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-semibold ${PRIORITY_BADGE_CLASSES[priority]}`}
    >
      <span
        aria-hidden="true"
        className={`h-1.5 w-1.5 rounded-full ${PRIORITY_DOT_CLASSES[priority]}`}
      />
      {formatPriorityLabel(priority)}
    </span>
  );
}

export function StatusBadge({ status }: { status: MatchStatus }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ${STATUS_BADGE_CLASSES[status]}`}
    >
      <span
        aria-hidden="true"
        className={`h-1.5 w-1.5 rounded-full ${STATUS_DOT_CLASSES[status]}`}
      />
      {formatStatusLabel(status)}
    </span>
  );
}

export function EcosystemBadge({ ecosystem }: { ecosystem: Ecosystem }) {
  return (
    <span
      className={`inline-flex items-center whitespace-nowrap rounded-md px-2 py-0.5 font-mono text-xs font-medium ${ECOSYSTEM_BADGE_CLASSES[ecosystem]}`}
    >
      {ecosystem}
    </span>
  );
}

export function ErrorBanner({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-900 shadow-xs"
    >
      <p className="font-medium">{message}</p>
      {onRetry && (
        <button
          type="button"
          className="rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-semibold text-red-800 shadow-2xs transition-colors hover:bg-red-100"
          onClick={onRetry}
        >
          Retry
        </button>
      )}
    </div>
  );
}

export function LoadingState({ label }: { label: string }) {
  return (
    <div
      role="status"
      className="flex items-center gap-3 rounded-xl border border-slate-200 bg-white px-5 py-8 text-sm text-slate-600 shadow-xs"
    >
      <span
        aria-hidden="true"
        className="inline-block h-4 w-4 animate-spin rounded-full border-2 border-slate-300 border-t-slate-700 motion-reduce:animate-none"
      />
      <span>{label}</span>
    </div>
  );
}

/**
 * Render plain advisory summary text with inline `code` backtick spans
 * highlighted as monospace chips — pure React nodes, zero raw HTML.
 */
export function SummaryText({ text }: { text: string }) {
  if (!text) return <span>—</span>;
  const parts = text.split(/(`[^`]+`)/g);
  return (
    <>
      {parts.map((part, index) => {
        if (part.length >= 2 && part.startsWith("`") && part.endsWith("`")) {
          return (
            <code
              key={index}
              className="mx-0.5 rounded border border-slate-200 bg-slate-100 px-1 py-0.5 font-mono text-[0.82em] text-slate-800"
            >
              {part.slice(1, -1)}
            </code>
          );
        }
        return <Fragment key={index}>{part}</Fragment>;
      })}
    </>
  );
}

export function SyncIcon({ spinning = false }: { spinning?: boolean }) {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 16 16"
      fill="none"
      className={`h-3.5 w-3.5 shrink-0 ${spinning ? "animate-spin motion-reduce:animate-none" : ""}`}
    >
      <path
        d="M13.5 8A5.5 5.5 0 0 1 4.1 11.9M2.5 8A5.5 5.5 0 0 1 11.9 4.1M11.9 1.75V4.3H9.35M4.1 14.25V11.7H6.65"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function SearchIcon() {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 16 16"
      fill="none"
      className="h-4 w-4 shrink-0 text-slate-400"
    >
      <circle cx="7" cy="7" r="4.5" stroke="currentColor" strokeWidth="1.5" />
      <path
        d="M10.5 10.5L13.75 13.75"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function ChevronIcon({ expanded }: { expanded: boolean }) {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 16 16"
      fill="none"
      className={`h-4 w-4 shrink-0 transition-transform duration-150 motion-reduce:transition-none ${expanded ? "rotate-90" : ""}`}
    >
      <path
        d="M6 3.75L10.25 8L6 12.25"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function ExternalLinkIcon() {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 12 12"
      fill="none"
      className="h-3 w-3 shrink-0 opacity-70"
    >
      <path
        d="M4.5 2.5H2.5V9.5H9.5V7.5M7 2.5H9.5V5M9.5 2.5L5.25 6.75"
        stroke="currentColor"
        strokeWidth="1.25"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function ShieldCheckIcon() {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 24 24"
      fill="none"
      className="h-10 w-10 text-emerald-600"
    >
      <path
        d="M12 3L19 6V11.5C19 16.1 16 20 12 21.2C8 20 5 16.1 5 11.5V6L12 3Z"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinejoin="round"
      />
      <path
        d="M9 12.2L11 14.2L15.2 10"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
