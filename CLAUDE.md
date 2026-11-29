# Working on Moments

Read this before changing anything. Every rule below exists because skipping it
broke something real in this repo, not as general advice.

## The one command

```sh
npm run test:all
```

Run it before saying a change works. It is `check` + 57 unit tests + three
browser suites, and takes a few minutes. Running a subset and reporting success
is how regressions ship here — the suites catch different things:

| Suite | What only it catches |
|---|---|
| `npm run check` | `index.html` hand-edited or stale; invalid JS; CSP no longer pinning the bundle |
| `npm test` | Pure logic: recovery codes, OPRF maths, token verification, and the **live** Google/Microsoft discovery documents |
| `test:shipped` | That the **committed** build works with its config untouched |
| `test:e2e` | Vault enrollment and every recovery factor against a real relay |
| `test:login` | A real OIDC sign-in: popup, redirect, JWKS, two OPRF servers |

## Never edit index.html

It is generated from `src/` by `npm run build`, which also minifies and re-pins
the CSP hashes. Edit `src/`, rebuild, commit both. `npm run check` fails if they
disagree. Hand-editing it produces a blank page and one console error, because
the CSP pins a hash of the inline bundle.

`npm run build -- --no-minify` gives a readable build for debugging. Don't
commit that one.

## Test what ships, not what you wrote

The build minifies. **Run the browser suites against the minified output**, not
an unminified convenience build — minification is a code transform and belongs
under test like any other. Same for `index.html`: `test:shipped` runs the
committed file with its config untouched, which is the only check that the
artifact people actually download works.

## Make sure a test can fail

Several assertions here once passed for the wrong reason:

- An assertion read `oprfA.seenBodies`, which does not exist — `undefined` made
  it vacuously true.
- A storage check used the key `moments-session`; the real one is
  `moments:session`, so it "passed" by reading nothing.
- A wipe check ran *after* a reload, and the app recreates its database on
  boot, so it would always have found one.

Before trusting a new assertion, break the thing it checks and watch it go red.

## Keep tests isolated

Factors share rate-limit budgets and relay state. One test exhausted the real
account's PIN budget and broke the next test, which then failed for an unrelated
reason and looked like a product bug. Use throwaway handles and separate
identities for anything that consumes a shared resource.

## "Flaky" is a diagnosis you have to earn

A failure that looked like test flake was a real focus race: `pickLogin` focused
an input on a 60ms timer, which could land after the user had started typing
elsewhere. Re-running until green would have shipped it. Find the cause first.

## Security claims are tested as attacks

Do not assert that something is safe. Write the attack, watch it succeed, then
fix it and watch it fail. That is how the OPRF oracle bug was found — the server
applied one global key to any point it was handed, so anyone with a valid
account could derive anyone else's key. A test that merely asserted "keys are
per-account" would have passed before the fix.

`test/no-single-provider.test.mjs` is the model: it plays Google at full
strength and asserts it still cannot derive the key. It also *demonstrates* the
real limit (unanimous OPRF collusion succeeds) rather than leaving it in prose.

## What cannot be tested here, and must not be claimed

- **Cross-device passkey sync.** Chrome's virtual authenticator exposes no PRF
  material over CDP, so a synced passkey cannot be emulated. PRF surviving a
  sync to different hardware needs real devices.
- **A real Google or Microsoft sign-in.** Needs registered OAuth credentials and
  a human at a consent screen. `test/live-providers.test.mjs` covers everything
  about their real endpoints that can be checked without those.
- **The deployed site.** Pushing to `main` is not the same as the site updating.

Say which of these is untested rather than implying coverage.

## Environment must not leak into the repo

`npm ci` has to work from a clean checkout. A `package-lock.json` once recorded
playwright as a symlink to a path that existed only in one container; `npm
install` tolerated it and CI could not. Never link a preinstalled dependency
into `node_modules` to avoid a download — pin the version and install it.

## Security-sensitive areas

Changes to the vault, the OPRF, or key handling need the implications described
in the PR. In particular:

- A recovery factor's secret must never reach a relay, a server, or a log.
- Vault reads are hostile input: signature-check before decrypting.
- An nsec carries no provenance — preserve `origin` so NIP-62 vanish is never
  offered for a key the user imported.
- Never add a single-OPRF-server fallback, and never let a partial OPRF result
  produce a key. Fail closed.
