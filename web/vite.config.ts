import { defineConfig } from "vitest/config";
import type { Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

/**
 * Inject a Content-Security-Policy <meta> into the PRODUCTION build
 * only (`apply: "build"` — Vite dev/HMR uses inline scripts + a
 * websocket that this policy would block, so dev stays CSP-free).
 *
 * What it does, directive by directive: this app only ever loads its
 * own JS/CSS and calls this origin's /api, so every fetch category is
 * locked to 'self'. The only `data:` allowance left is img-src, solely
 * for the inline SVG favicon in index.html; fonts are the self-hosted
 * @fontsource-variable/inter and @fontsource-variable/jetbrains-mono
 * .woff2 files (bundled same-origin, latin/latin-ext subsets — see
 * index.css for why the tiny cyrillic subset is not inlined as a
 * data: URI) and the production app uses no websockets (HMR is
 * dev-only, where this CSP is absent), so font-src has no `data:` and
 * connect-src has no `ws:`/`wss:`. A future feature needing an external origin should add
 * exactly that origin to the one directive it needs — never
 * 'unsafe-inline' for scripts (that would let injected markup run
 * code; we render all API text as plain text, no raw HTML anywhere).
 * style-src has no 'unsafe-inline': the app sets no inline styles and
 * the built CSS is a same-origin linked stylesheet (verified via
 * `npm run preview`, VW-11). frame-ancestors is omitted because a
 * <meta> CSP cannot enforce it anyway (that needs a real header).
 */
function cspMetaPlugin(): Plugin {
  const policy =
    "default-src 'self'; script-src 'self'; style-src 'self'; " +
    "img-src 'self' data:; font-src 'self'; connect-src 'self'; " +
    "object-src 'none'; base-uri 'self'";
  return {
    name: "csp-meta",
    apply: "build",
    transformIndexHtml(html) {
      // Right after <head> (VW-11), so the policy governs every element
      // that follows — previously it landed after Vite's injected
      // script/stylesheet tags, just before </head>.
      return html.replace(
        "<head>",
        `<head>\n    <meta http-equiv="Content-Security-Policy" content="${policy}" />`,
      );
    },
  };
}

// Shared dev/preview proxy to the Rust API. Browser code calls
// same-origin "/api/..." paths; Vite forwards those to the Rust server
// so no CORS is ever needed. `changeOrigin: true` is explicitly
// REQUIRED (VW-20): it rewrites the proxied Host header to the target,
// which is what passes the API server's Host allow-list
// (`127.0.0.1:<port>` / `localhost:<port>`). Without it the upstream
// would see the dev/preview origin's Host (ports 5173/4173) and reject
// every proxied request with 403. (The string shorthand happens to
// default changeOrigin to true in Vite 8; spelled out here so nobody
// "simplifies" it away, for dev and preview alike — VW-12.)
// F-13: target follows BIND_ADDR — run.sh exports VITE_API_TARGET from
// the .env port; direct `npm run dev/preview` keeps the :3000 default.
// (globalThis cast: this project has no @types/node for `process`.)
const viteEnv = (
  globalThis as { process?: { env?: Record<string, string | undefined> } }
).process?.env;
const apiTarget = viteEnv?.VITE_API_TARGET || "http://127.0.0.1:3000";
const apiProxy = {
  "/api": { target: apiTarget, changeOrigin: true },
};

// Vite dev server + React plugin + Tailwind CSS v4 (the Vite plugin
// scans sources itself — no tailwind.config/postcss files needed).
export default defineConfig({
  plugins: [react(), tailwindcss(), cspMetaPlugin()],
  server: {
    port: 5173,
    proxy: apiProxy,
  },
  // VW-12: `npm run preview` serves the production build same-origin
  // and proxies /api exactly like dev, so the documented production
  // command works against the CSP's connect-src 'self'.
  preview: {
    port: 4173,
    proxy: apiProxy,
  },
  // Vitest (tests only; the `test` key is ignored by vite build/dev).
  // The CSP plugin above is build-only and stays untouched.
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test-setup.ts"],
    include: ["src/**/*.test.{ts,tsx}"],
  },
});
