import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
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
// component, so re-renders never recreate the cache).
const queryClient = new QueryClient();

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
