import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ApiError } from "./api";
import App from "./App";
import "./index.css";

// Theme before first render (no flash of the wrong theme): stored choice
// wins, else prefers-color-scheme. localStorage access can throw
// (privacy mode), so it is wrapped and falls back to the media query.
function applyInitialTheme() {
  let dark: boolean;
  try {
    const stored = window.localStorage.getItem("vulnwatch-theme");
    dark =
      stored === "dark"
        ? true
        : stored === "light"
          ? false
          : window.matchMedia("(prefers-color-scheme: dark)").matches;
  } catch {
    dark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  }
  document.documentElement.classList.toggle("dark", dark);
}
applyInitialTheme();

// One QueryClient for the app's lifetime (created once, outside any
// component, so re-renders never recreate the cache). F-09: 4xx errors
// (400/404/409…) are final — surface them immediately instead of the
// default 3 exponential-backoff retries (~7s of spinner); other
// failures (network/5xx) retry once.
const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: (failureCount, error) => {
        if (error instanceof ApiError && error.status >= 400 && error.status < 500) {
          return false;
        }
        return failureCount < 1;
      },
    },
  },
});

const rootElement = document.getElementById("root");
if (!rootElement) {
  throw new Error("root element missing from index.html");
}

createRoot(rootElement).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <App />
    </QueryClientProvider>
  </StrictMode>,
);
