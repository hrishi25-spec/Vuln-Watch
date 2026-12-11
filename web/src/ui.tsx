import { Fragment, useState } from "react";
import type { Ecosystem, MatchStatus, Priority } from "./api";
import { formatPriorityLabel, formatStatusLabel } from "./format";

/* Shared visual primitives. Color comes only from the semantic tokens in
   index.css (Tailwind v4 @theme) — never raw palette classes here, so
   light/dark stay consistent. Meaning is always carried by text. */

const PRIORITY_BADGE_CLASSES: Record<Priority, string> = {
  Critical: "bg-critical-bg text-critical-text border-critical-border",
  High: "bg-high-bg text-high-text border-high-border",
  UpdateNow: "bg-update-bg text-update-text border-update-border",
  Low: "bg-low-bg text-low-text border-low-border",
};

const PRIORITY_DOT_CLASSES: Record<Priority, string> = {
  Critical: "bg-white",
  High: "bg-high-text",
  UpdateNow: "bg-update-text",
  Low: "bg-low-text",
};

/* Status is quieter than priority: neutral chip, colored dot only. */
const STATUS_DOT_CLASSES: Record<MatchStatus, string> = {
  new: "bg-accent-solid",
  acknowledged: "bg-update-text",
  ignored: "bg-muted",
  fixed: "bg-success",
};

export function BrandMark() {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 32 32"
      className="h-8 w-8 shrink-0"
      fill="none"
    >
      <rect width="32" height="32" rx="7" className="fill-accent-solid" />
      <path
        d="M16 6.25L23.75 9.65V15.6C23.75 20.5 20.45 24.75 16 26.15C11.55 24.75 8.25 20.5 8.25 15.6V9.65L16 6.25Z"
        stroke="#ffffff"
        strokeWidth="1.75"
        strokeLinejoin="round"
      />
      <circle cx="16" cy="15.75" r="2.75" fill="#ffffff" />
    </svg>
  );
}

export function PriorityBadge({ priority }: { priority: Priority }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded px-2 py-0.5 text-xs font-semibold border ${PRIORITY_BADGE_CLASSES[priority]}`}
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
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded border border-border bg-subtle px-2 py-0.5 text-xs font-medium text-ink">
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
    <span className="inline-flex items-center whitespace-nowrap rounded border border-border bg-subtle px-1.5 py-0.5 font-mono text-[11px] font-medium text-ink">
      {ecosystem}
    </span>
  );
}

export function ErrorBanner({
  message,
  onRetry,
  onDismiss,
}: {
  message: string;
  onRetry?: () => void;
  onDismiss?: () => void;
}) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-danger-border bg-danger-bg px-4 py-3 text-sm text-danger"
    >
      <p className="font-medium">{message}</p>
      {(onDismiss || onRetry) && (
        <div className="flex items-center gap-2">
          {onDismiss && (
            <button
              type="button"
              className="rounded-md border border-transparent px-2 py-1 text-xs font-medium text-danger transition-colors hover:border-danger-border hover:bg-surface"
              onClick={onDismiss}
            >
              Dismiss
            </button>
          )}
          {onRetry && (
            <button
              type="button"
              className="rounded-md border border-danger-border bg-surface px-3 py-1 text-xs font-semibold text-danger transition-colors hover:bg-danger-bg"
              onClick={onRetry}
            >
              Retry
            </button>
          )}
        </div>
      )}
    </div>
  );
}

export function LoadingState({ label }: { label: string }) {
  return (
    <div
      role="status"
      className="overflow-hidden rounded-lg border border-border bg-surface p-4"
    >
      <span className="sr-only">{label}</span>
      <div aria-hidden="true" className="space-y-3 motion-reduce:animate-none">
        <div className="h-3.5 w-40 animate-pulse rounded bg-subtle motion-reduce:animate-none" />
        {[0, 1, 2].map((row) => (
          <div key={row} className="flex items-center gap-3">
            <div className="h-3.5 w-48 animate-pulse rounded bg-subtle motion-reduce:animate-none" />
            <div className="h-3.5 flex-1 animate-pulse rounded bg-subtle motion-reduce:animate-none" />
            <div className="hidden h-3.5 w-20 animate-pulse rounded bg-subtle motion-reduce:animate-none sm:block" />
          </div>
        ))}
      </div>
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
              className="mx-0.5 rounded border border-border bg-subtle px-1 py-0.5 font-mono text-[0.82em] text-ink"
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

function SunIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" className="h-[18px] w-[18px]">
      <circle cx="12" cy="12" r="4" stroke="currentColor" strokeWidth="1.75" />
      <path
        d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M19.1 4.9l-1.4 1.4M6.3 17.7l-1.4 1.4"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinecap="round"
      />
    </svg>
  );
}

function MoonIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" className="h-[18px] w-[18px]">
      <path
        d="M20 13.5A8 8 0 1 1 10.5 4a6.5 6.5 0 0 0 9.5 9.5Z"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function ThemeToggle() {
  const [dark, setDark] = useState(() =>
    document.documentElement.classList.contains("dark"),
  );

  function toggle() {
    const next = !dark;
    setDark(next);
    document.documentElement.classList.toggle("dark", next);
    try {
      window.localStorage.setItem("vulnwatch-theme", next ? "dark" : "light");
    } catch {
      // Storage unavailable (privacy mode): the toggle still works.
    }
  }

  return (
    <button
      type="button"
      aria-pressed={dark}
      aria-label={dark ? "Switch to light theme" : "Switch to dark theme"}
      onClick={toggle}
      className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-border bg-surface text-muted transition-colors hover:bg-subtle hover:text-ink"
    >
      {dark ? <SunIcon /> : <MoonIcon />}
    </button>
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

export function SearchIcon({ className = "h-4 w-4 shrink-0 text-muted" }: { className?: string }) {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 16 16"
      fill="none"
      className={className}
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

export function ArrowLeftIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 16 16" fill="none" className="h-3.5 w-3.5 shrink-0">
      <path
        d="M13.5 8H3M6.75 3.75L2.5 8l4.25 4.25"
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

export function ShieldCheckIcon({ className = "h-10 w-10 text-success" }: { className?: string }) {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 24 24"
      fill="none"
      className={className}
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
