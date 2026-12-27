# Web application

## Run and self-host

The [release ZIP](https://github.com/damien-sorin/pq-secret-exchange/releases)
contains the complete static website and third-party licenses. Extract it to a
static web server; no application server or Node.js is needed at runtime.
Use HTTPS for network hosting, or localhost for local development.
Links with both valid exchange options start the exchange automatically and
keep those options locked. Incomplete links still require a manual start.
Configuration links, fixed public bundles, and encrypted partial secrets can be
copied or shared through the browser's native share dialog. Unsupported share
buttons are hidden.
When explanations are enabled, a final section explains current sharing
restrictions; no informational notice boxes are shown for these restrictions.
Copying is offered when native sharing is unavailable or fails. Continue is the
primary action in step 2, disabled until the local output is fixed and the
partner input is valid. Step 2 generates the partial secret when Continue is pressed.
Step 3 calculates the shared secret in the background as soon as possible, without
navigating away. Continue remains visible but disabled until calculation succeeds,
then opens step 4. After a calculation failure, Continue allows retrying it.
Step 1 places the independently generated secret preview in an expandable
status box, which reports when the preview is running, stopped, or unavailable.
Completion uses separate centered cards: a green result card with a short
success heading and a blue SAS information card. Decorative key and code icons
sit beside their centered headings in both cards. The secret is masked by default; the eye button reveals or hides
the full output. The secret stays centered independently of the eye button,
which moves below it on narrow screens. Copy secret always copies the actual result, even while masked.
New results and resets restore masking. This is visual masking, not encryption.
The SAS code remains visible in its own card below the result, with comparison guidance
in its tooltip and under Explanations; successful calculation
does not authenticate the partner. The footer offers Copy secret and either
Share verification code or Copy verification code, using the same share-error
fallback as the exchange steps. Only the displayed SAS is copied or shared, never
the shared secret along with it. Failures are displayed locally. Earlier steps remain
expandable; resetting them clears the result and returns to the exchange.
All advancing actions are in the step footer, not beside data fields. Only the
current primary action is shown: Start in step 1; Continue in step 2;
Continue in step 3, enabled after successful calculation or to retry a failure. Advanced steps
hide their primary actions. Automatic calculation on valid partner input is
unchanged, and resets restore the corresponding primary action.
Secondary actions keep their order in the first footer row, with Reset aligned
right. The visible primary action occupies a full-width row underneath.
Key-generation status boxes inherit the current step color.
Steps 2 and 3 keep their own output inside the expandable status box; the public
bundle follows the three individual key/nonce fields after a horizontal divider.
A pulse responds to actual random-pool updates from input and periodic browser
random samples. The event label and pulse sit right-aligned in the status heading
row, with the label before the pulse. Narrow screens truncate the status text
with an ellipsis; its full text remains available to screen readers and in a tooltip.
Each step has its own count of pool events used in its latest
successful generation. Newly captured events appear in that count only after
successful regeneration; other steps and collector resets cannot overwrite it.
Fixing output freezes its count, and clearing that output resets the count.
The event count is not an entropy estimate or a security target. Generation always
uses secure browser randomness; there is no required amount of mouse movement.
Pulses stop when output is fixed, generation fails, or the step is inactive,
and respect the reduced-motion setting.
Whenever a different visible step becomes active, the entropy collector resets
its event count and collected-input indicator, reseeds its pool with fresh secure
browser randomness, and restarts periodic sampling. Internal phase changes within
the same step and merely expanding a step do not reset it.
Steps turn green as soon as all their intended success notices are visible:
configuration copied or shared; own bundle fixed and partner bundle valid;
own partial secret copied or shared and partner partial secret valid; result calculated.
Cancelling or failing a transfer can fix the output without transferring it.
All Share buttons briefly confirm completion, just like Copy. A pending or
cancelled browser dialog is not reported as successfully shared, and completed
sharing does not confirm receipt by the partner.
This visual success does not advance the exchange or enable an unfinished calculation.
Active errors still take precedence. Enabled primary actions use their step's color;
disabled and secondary actions retain their existing styling.
The first three step footers have one secondary Reset action. There are no separate Reset all
buttons; resetting the key-exchange step still clears its dependent results.
Step 1 keeps Start as primary, with either Share config (when
supported) or Copy config and Reset as secondary actions. A matching instruction is replaced with a success
notice only after copying or sharing completes for the current configuration.
Successful copying or clicking Share locks the option fields until Reset.
Resetting step 1 restores the instruction; cancelled, failed,
or stale operations do not show success. A failed configuration share hides Share config and
reveals Copy config for the rest of the page session; cancellation is not a
failure. Steps 2 and 3 use the same Copy/Share alternative in their footers for
the local public bundle and encrypted partial secret. Both actions become available
as soon as the corresponding output is ready and automatically fix it on click.
Valid partner input also fixes the local output; there are no separate Lock buttons.
A failed share switches only that
output to Copy for the rest of the page session. Key-detail copy buttons
remain beside their fields; Copy secret is in the completion footer.
Steps 2 and 3 also provide a secondary Paste action for their partner input,
before the Copy/Share alternative.
Partner input hints are replaced by green format-valid success boxes when valid data are entered; these
remain until the input is changed or reset, including after advancing the exchange.
The local send hint names the available action: copy and send to the partner,
or share with the partner. It appears as soon as output is ready. For the bundle,
an attempted transfer replaces it with a locking confirmation. For the partial
secret, the hint remains until copying or sharing succeeds, even if the output
was fixed earlier. Successful transfer notices identify the action. Errors are
still displayed separately.
Each action hint is replaced one-for-one, preserving the happy-path step height.
Generating new output restores its hint;
copying key details or the final secret does not dismiss an exchange send hint.
Identical local and partner bundles or encrypted partial secrets produce a
non-blocking warning. Comparisons use decoded bytes, ignoring Base64 whitespace.
Warnings follow the current data and are cleared on input changes or reset.
Clipboard text is read only on a click and processed through the same validation
and automatic locking/calculation as manual input. A locked partner input changes
Paste to Clear instead of disabling the action. Clearing keeps the local output
of that step, removes the partner input and dependent results, and restores Paste
and the waiting hint. Unavailable inputs still disable the action, and delayed
reads or calculations cannot restore cleared data.
Clipboard read errors explain the browser restriction and retain the input.
There is no automatic clipboard monitoring: `clipboardchange` is experimental
and unsupported in Firefox and Safari, and clipboard access requirements vary by browser.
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
Messages appear as individual boxes ordered by success, error, notice, and warning.
Their icons identify the category visually; localized category names remain available
to screen readers.
Field severity remains error, warning, notice, success: a success box never
overrides an input error or an identical-data warning.
Click a box or use its keyboard-focusable heading to show or hide full details.
An expanded box also shows its complete summary when it was truncated.
When changing steps, focus moves to the new step heading rather than opening a
mobile keyboard; transitions within the same step do not move focus.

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
describes HKDF-SHA-512 and the mapping. Public bundles describe their components as
`ML-KEM-1024|X25519|Nonce · Base64`. Both encrypted partial-secret fields use
`ML-KEM-1024 · Base64`.
Their lengths are shown at the bottom right; exchange and final-secret copy
actions are in the step footers. On narrow screens, field descriptions move
below the full-width labels to avoid unnecessarily truncating them.
Base64 fields show decoded bytes followed by text characters, including
input fields. These byte counts are data sizes, not security-strength estimates.
Secret fields show actual data bytes for complete encodings. Truncated hex/Base64url
convert their exact bit counts to bytes, including fractional bytes. Other truncated
mappings show theoretical alphabet capacity prefixed with `~` and capped at 32 bytes.
Values are rounded to at most one localized decimal place, without trailing zeroes.
Hovering over an approximate count explains that it is theoretical capacity, not
an actual file size or security strength. The character count follows the byte
count. This is not a guarantee of entropy. Invalid encodings
are identified explicitly instead of showing a decoded length.
Wrapped one-line output fields adapt to the available width; public-key and
nonce outputs show up to three lines, while the preview and shared secret grow
to fit their contents. Multiline output areas use whole line heights plus half
the line spacing. Existing three-line exchange fields remain scrollable.
Steps use a consistent one-rem gap between content sections, tighter half-rem
gaps within notice stacks, and separated action footers with compact buttons.

## Hybrid derivation

The public bundles are ordered lexicographically by their bytes; ciphertexts
break ties. Each ordered ML-KEM secret and ciphertext belongs to the recipient
of that ciphertext. The SHA-512 salt hashes the UTF-8 label
`PQ-Secret-Exchange-HKDF-SHA512-v1`, followed by the two ordered 1632-byte
public bundles and the two corresponding 1568-byte ciphertexts. Nonces are
already included in the public bundles.

HKDF-SHA-512 extracts from the concatenation of the two ordered 32-byte ML-KEM
secrets and the 32-byte X25519 secret. HKDF-Expand derives two separate 32-byte
values using the UTF-8 info strings `shared-secret` and `sas`. The former is
the raw shared secret; the first eight bytes of the latter map to the SAS
letters using each byte modulo 26. This derivation is not compatible with
earlier alpha versions and is an application-specific protocol.

## Develop

Development takes place on `dev`; `main` is reserved for stable releases.
The source checkout does not contain the generated third-party browser bundles.
With Node.js 20.19 or later, build them from the `web` directory:

```sh
npm ci --prefix build/noble-hashes
npm run build --prefix build/noble-hashes
npm ci --prefix build/noble-curves
npm run build --prefix build/noble-curves
npm ci --prefix build/noble-post-quantum
npm run build --prefix build/noble-post-quantum
```

The bundles and their licenses are generated in `libs/ext/` and are not
checked in. ML-KEM, X25519, SHA-3/SHAKE and HKDF use the bundled Noble
implementations; the SHA-512 transcript digest uses Web Crypto. The entropy
pool and protocol orchestration remain application-specific. To serve the
application locally from `web`, for example with Python:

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
