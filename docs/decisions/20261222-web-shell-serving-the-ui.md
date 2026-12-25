# What the server has to do to serve the web UI

The UI is static files: `pnpm build` in `web/` writes them to `web/dist`. This is what it
expects from whatever serves them.

## Decision

**The Content Security Policy is in the page.** `web/.env.production` holds it, and
`index.html` carries it in a `<meta>` tag, so it applies whoever serves the files. It allows
only files from the UI's own origin: no inline scripts or styles, no `data:` or `blob:` URLs, no
frames, and no form that submits anywhere.

**The server adds what a page can't say about itself,** on every response:

| Header | Value |
|---|---|
| `Content-Security-Policy` | `frame-ancestors 'none'` |
| `X-Content-Type-Options` | `nosniff` |
| `Cross-Origin-Opener-Policy` | `same-origin` |

The browser enforces both policies, so neither has to repeat the other.

**Paths.**
- `/assets/*` has a hash in every name: `Cache-Control: public, max-age=31536000, immutable`.
  A missing one is a 404, never the page.
- Any other path without a file is a page of the app. It gets `index.html`, with `no-cache`.

**The API is on the same origin** and speaks the Connect protocol at `/<package>.<Service>/<Method>`.
- The session is a cookie that is `HttpOnly`, `Secure` and `SameSite=Strict`. The UI never sees
  a token.
- A call without a session fails with `unauthenticated`. The UI then asks the user to sign in,
  and goes back to the page they were on.
- The server should refuse calls without the `Connect-Protocol-Version` header. The UI always
  sends it, and a page on another origin can't without a CORS preflight, which nothing answers.

**Sign-in** uses `panoptes.api.v1.SessionService`. A new installation has no users, so the UI
asks for the setup code and creates the first one.

**Trying the UI out without a server:** `pnpm dev`, or a build with `VITE_SAMPLE=true`, shows
made-up devices and says so in the header. Any other build only talks to the server.

## What it rules out

- Libraries that add `<style>` elements or inline scripts at run time. CodeMirror does, unless it
  runs in a shadow root, where it uses constructed style sheets. So the query bar has one.
- Serving the UI and the API from different origins.
