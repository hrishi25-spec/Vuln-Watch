import type { MatchStatus, Priority } from "./api";

/**
 * Format an ISO timestamp from the API for display.
 * Uses the browser's locale date format instead of showing the raw
 * API timestamp. Missing/unparseable values show an em dash.
 */
export function formatDate(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

/**
 * Shorten a long string by replacing its middle with "...", keeping
 * both ends visible: a 40-character git commit hash becomes
 * `abcdef0123456...cdef` style text. Callers put the full value in a
 * `title` attribute so it is still one hover away.
 */
export function truncateMiddle(value: string, maxLength = 20): string {
  if (value.length <= maxLength) return value;
  const tailLength = 4;
  const headLength = maxLength - 3 - tailLength; // 3 = the ellipsis
  return `${value.slice(0, headLength)}...${value.slice(-tailLength)}`;
}

export function formatPriorityLabel(priority: Priority): string {
  switch (priority) {
    case "UpdateNow":
      return "Update Now";
    default:
      return priority;
  }
}

export function formatStatusLabel(status: MatchStatus): string {
  switch (status) {
    case "new":
      return "New";
    case "acknowledged":
      return "Acknowledged";
    case "ignored":
      return "Ignored";
    case "fixed":
      return "Fixed";
  }
}
