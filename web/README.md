# Web application

## Run and self-host

The [release ZIP](https://github.com/damien-sorin/pq-secret-exchange/releases)
contains the complete static website and third-party licenses. Extract it to a
static web server; no application server or Node.js is needed at runtime.
Use HTTPS for network hosting, or localhost for local development.
Links with both valid exchange options start the exchange automatically and
keep those options locked. Incomplete links still require a manual start.

## Develop

Development takes place on `dev`; `main` is reserved for stable releases.
The source checkout does not contain the generated third-party browser bundles.
With Node.js 20.19 or later, build them from the `web` directory:

```sh
npm ci --prefix build/noble-hashes
npm run build --prefix build/noble-hashes
npm ci --prefix build/noble-post-quantum
npm run build --prefix build/noble-post-quantum
```

The bundles and their licenses are generated in `libs/ext/` and are not
checked in. To serve the application locally from `web`, for example with
Python:

```sh
python -m http.server 8000
```

Open [the application](http://localhost:8000/) or
[the browser tests](http://localhost:8000/tests/public-bundle.html). The test
page reports whether the tests passed or failed.

### Layout

- [`index.html`](index.html), [`styles.css`](styles.css), and [`app.js`](app.js):
  interface and application logic.
- [`controls.js`](controls.js) and [`translations.js`](translations.js):
  shared controls and UI strings.
- [`libs/`](libs/): cryptographic API, implementations, and generated
  third-party bundles.
- [`build/`](build/): independent dependency builds and lockfiles.
- [`tests/`](tests/): browser-based functional tests.

## Releases

Web tags use `YYYY-MM.N-web-alpha.N`, `YYYY-MM.N-web-beta.N`, or
`YYYY-MM.N-web` for stable releases. Pre-release tags must point to a commit
reachable from `dev`; stable tags must be reachable from `main`.

[GitHub Actions](../.github/workflows/release-web.yml) builds the release ZIP
and deploys the most recently published web release to `unstable/` and the
most recent stable web release to the site root. The previous `stable/` path
remains available. Pushes to `dev` also update `dev/` with the current
development branch; deployments rebuild all paths together. The `github-pages`
environment must allow the `dev` branch and web release tags. The build checks
JavaScript syntax; browser tests run separately.
