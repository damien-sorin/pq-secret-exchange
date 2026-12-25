# Web application

## Run and self-host

The [release ZIP](https://github.com/damien-sorin/pq-secret-exchange/releases)
contains the complete static website and third-party licenses. Extract it to a
static web server; no application server or Node.js is needed at runtime.
Use HTTPS for network hosting, or localhost for local development.
Links with both valid exchange options start the exchange automatically and
keep those options locked. Incomplete links still require a manual start.
Configuration links and fixed public bundles can be copied or shared through
the browser's native share dialog. Unsupported share buttons are hidden.
When explanations are enabled, a final section explains current sharing
restrictions; no informational notice boxes are shown for these restrictions.
Copying remains available. In step 2, Lock is the primary action until the local
bundle is fixed, then Continue becomes primary and generates the partial secret
once the partner bundle is valid.
Step 1 keeps Start as primary, followed by Reset and either Share config (when
supported) or Copy config. A failed configuration share hides Share config and
reveals Copy config for the rest of the page session; cancellation is not a
failure. Bundle copying and sharing in step 2 remain separate actions.
Share buttons remain usable while a previous share promise is unsettled; the
browser controls concurrent dialogs. Late errors from older attempts do not
overwrite the latest attempt.
Expanded sharing errors include the browser's error name and message, so mobile
failures can be diagnosed without access to a developer console.
For Mozilla bug 2063832 (Firefox Android only sharing once per page load), an
`InvalidStateError` can retry in a prepared, same-origin frame, provided the
click still has user activation and that frame supports the data. Further shares
use fresh prepared frames, without reloading or moving the exchange state.
At most two hidden sharing frames are retained; unsupported sharing and other
errors still use the existing handling. Native Android behavior needs device
validation in addition to the browser regression tests.
Native sharing requires an HTTP(S) link; directly opened `file:` links can only
be copied.
Messages appear as individual boxes ordered by error, warning, and notice.
Click a box or use its keyboard-focusable heading to show or hide full details
below the unchanged brief summary.

The character-count default and upper limit are calculated from the 32-byte
derived secret and the selected alphabet: ASCII94 and Base85 use 40, Base62
and Base64url 43, Base58 44, and hexadecimal 64. For variable-length base-X
encodings, this is the smallest maximum that can represent every possible
secret. Shorter encodings remain unpadded. A manually chosen count is retained
when changing mappings if it is still valid; otherwise the new default is used.
Only positive whole numbers up to this limit are accepted, including in links.
Zero means no characters and is invalid. Longer output is not supported yet.

Exchange data fields share a top-left label and a top-right data description,
without additional generation or lock-status captions.
Field labels remain on one line and use an ellipsis when space is limited;
hovering over a label shows its complete localized text.
The secret-preview label instead explains the currently selected mapping in its tooltip.
The preview describes random bits and the selected mapping; the derived secret
describes SHA-512 and the mapping. Public bundles describe their components as
`ML-KEM-1024|X25519|Nonce · Base64`. Both encrypted partial-secret fields use
`ML-KEM-1024 · Base64`.
Their lengths are shown at the bottom right; copy/lock actions remain at the
bottom left. Base64 fields show decoded bytes followed by text characters, including
input fields. These byte counts are data sizes, not security-strength estimates.
Secret fields show actual data bytes for complete encodings. Truncated hex/Base64url
convert their exact bit counts to bytes, including fractional bytes. Other truncated
mappings show theoretical alphabet capacity prefixed with `~` and capped at 32 bytes.
Values are rounded to at most one localized decimal place, without trailing zeroes.
Hovering over an approximate count explains that it is theoretical capacity, not
an actual file size or security strength. The character count follows the byte
count. This is not a guarantee of entropy. Invalid encodings
are identified explicitly instead of showing a decoded length.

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
The [notice integration tests](tests/notices-tests.html) trigger every registered
message in every allowed step through application inputs and handlers, with
controlled browser/cryptographic failures where required. Each scenario loads a
fresh application and checks the visible category, summary, and expanded details
in all languages. Successful cases use a self-exchange with freshly generated
keys and ciphertexts. New registered messages without scenarios fail the tests.
Run this page once over HTTPS or localhost and once through a `file:` URL:
native-sharing error scenarios require a secure web context, while local-file notices
require a real local-file context. Each run explicitly reports cases requiring
the other context. File tests require same-origin access to local iframes.
Defensive handlers are also invoked with missing outputs or failed generation.
Expected injected failures are logged by the application.
For text and design review, open [the notice gallery](reviews/notices.html).
It shows every message variant in its application step, with language selection
and controls to expand or collapse all boxes. Its data is illustrative; it uses
the application's translations, notice renderer, and CSS without cryptographic
dependencies, so it can also be opened directly from the filesystem.

### Layout

- [`index.html`](index.html), [`styles.css`](styles.css), and [`app.js`](app.js):
  interface and application logic.
- [`controls.js`](controls.js) and [`translations.js`](translations.js):
  shared controls and UI strings.
- [`notices.js`](notices.js): shared notice registry, rendering, and field associations.
- [`libs/`](libs/): cryptographic API, implementations, and generated
  third-party bundles.
- [`build/`](build/): independent dependency builds and lockfiles.
- [`tests/`](tests/): browser-based functional tests.
- [`reviews/`](reviews/): standalone text and design review pages.

### Adding notices

Register each message in `NOTICE_DEFINITIONS` in [`notices.js`](notices.js), with
its category, allowed visible step IDs, and `sampleParams` for any placeholders.
Add its long text and `<key>Short` text in every language in
[`translations.js`](translations.js). The application validates message keys and
step assignments against this registry; the review gallery derives all boxes
from it automatically, with no separate list to maintain.
The browser tests check gallery coverage and placement against the registry.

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
