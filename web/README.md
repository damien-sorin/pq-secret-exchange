# Web application

## Run and self-host

The [release archives](https://github.com/damien-sorin/pq-secret-exchange/releases)
contain the complete static website and third-party licenses. Extract one to a
static web server; no application server or Node.js is needed at runtime.
Use HTTPS for network hosting, or localhost for local development.
Links with all five valid exchange options start the exchange automatically and
keep those options locked. Incomplete links still require a manual start.
Configuration links, fixed public bundles, and encrypted partial secrets can be
copied or shared through the browser's native share dialog. Unsupported share
buttons are hidden.
When explanations are enabled, each of the four steps starts with exactly one
explanation box tailored to the current workflow, and a final section explains
current sharing restrictions; no informational notice boxes are shown for these
restrictions or for SAS comparison guidance.
Copying is offered when native sharing is unavailable or fails. Continue is the
primary action in step 2, disabled until the local output is fixed and the
partner input is valid. Step 2 generates the partial secret when Continue is pressed.
Step 3 calculates the shared secret in the background as soon as possible, without
navigating away. Continue remains visible but disabled until calculation succeeds,
then opens step 4. After a calculation failure, Continue allows retrying it.
Step 1 groups cryptography in an initially collapsed box and output in an
always-open box. The output box contains the independently generated secret
preview without data description, length counter, or status line; its tooltip
names the selected mapping. The preview cannot be selected, focused, or copied.
Algorithm choices show published classical strength estimates with NIST tiers
and NIST PQC categories with their AES benchmarks; the step 1 explanation
describes these labels. They are not guarantees for the exchange.
KDF strength depends on its input and output rather than a fixed bit count.
Steps 2 and 3 place the partner input in a separate, always-open status box.
Completion uses separate centered cards: a green result card with a short
success heading and a blue SAS information card. Decorative key and code icons
sit beside their centered headings in both cards. The secret is masked by default; the eye button reveals or hides
the full output. The secret stays centered independently of the eye button,
which moves below it on narrow screens. Copy secret always copies the actual result, even while masked.
New results and resets restore masking. This is visual masking, not encryption.
The SAS code remains visible in its own card below the result, with comparison guidance
in its tooltip and in the step 4 explanation; successful calculation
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
remain beside their fields; the own public bundle also has a Copy button beside
its field, which behaves like the footer Copy action and is shown even when
Share replaces Copy in the footer. Copy secret is in the completion footer.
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

The default configuration is X448, ML-KEM-1024, HKDF-SHA3-512 and 64 ASCII94
characters. X25519, P-384, P-521 and RSA-OAEP-SHA-256 with 3072-, 4096- or
8192-bit keys; ML-KEM-768; HKDF-SHA-512 and BLAKE3 KDF are also available.
Classical algorithm labels show the published estimated classical security
strength first, followed by the conservative
[NIST SP 800-57 security strength tier](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final).
Estimates: X25519 ≈128 and X448 ≈224 bits
([RFC 7748](https://www.rfc-editor.org/rfc/rfc7748)); P-384 192 and P-521 256
bits (SP 800-57); RSA-3072 128, RSA-4096 152 and RSA-8192 200 bits
([NIST SP 800-56B Rev. 2](https://csrc.nist.gov/pubs/sp/800/56/b/r2/final), Appendix D).
None of these values indicate post-quantum security.
RSA uses Web Crypto in a secure context; local-file support depends on the browser. RSA key
generation uses the browser's secure random source, and 8192-bit keys can take
significantly longer. Live RSA regeneration is serialized; intermediate
requests are coalesced and stale results discarded. Both parties must select the same cryptographic and output
options. A mismatched configuration digest in a public bundle is rejected.
The default output length is 64 characters. A chosen length is retained when
changing alphabets; invalid values must be corrected explicitly. HKDF permits
at most 16,320 bytes per expansion, so the character limit depends on the
alphabet. BLAKE3 has no fixed KDF output limit, but browser memory and execution
time still apply. The limit is shown in the length field's tooltip.
The displayed alphabet capacity is not a guarantee of entropy or security strength.

Exchange data fields share a top-left label and a top-right data description,
without additional generation or lock-status captions.
Field labels remain on one line and use an ellipsis when space is limited;
hovering over a label shows its complete localized text.
The secret-preview label instead explains the currently selected mapping in its tooltip.
The preview describes random bits and the selected mapping; the derived secret
describes the selected KDF and mapping. Public bundles contain a configuration
digest, public keys and nonce; encrypted partial-secret fields identify the
selected ML-KEM variant and, for RSA, the RSA transport.
Their lengths are shown at the bottom right; exchange and final-secret copy
actions are in the step footers. On narrow screens, field descriptions move
below the full-width labels to avoid unnecessarily truncating them.
Base64 fields show decoded bytes followed by text characters, including
input fields. These byte counts are data sizes, not security-strength estimates.
Secret fields show theoretical alphabet capacity in bytes, including fractional
bytes; non-power-of-two alphabets are marked with `~`.
Values are rounded to at most one localized decimal place, without trailing zeroes.
Hovering over an approximate count explains that it is theoretical capacity, not
an actual file size or security strength. The character count follows the byte
count. This is not a guarantee of entropy. Invalid encodings
are identified explicitly instead of showing a decoded length.
Wrapped one-line output fields adapt to the available width; public-key and
nonce outputs show up to three lines, while the preview and shared secret grow
to fit their contents. Multiline output areas use whole line heights plus half
the line spacing. Existing three-line exchange fields remain scrollable.
Continuously regenerated output fields and the secret preview keep their tallest
line count for values of the same length, so their height does not flicker;
clearing the output, a width change, or a different length recalculates it.
Steps use a consistent one-rem gap between content sections, tighter half-rem
gaps within notice stacks, and separated action footers with compact buttons.

## Hybrid derivation

The version 2 public bundle is Base64 of `PQS2`, SHA3-256 of the UTF-8 JSON
array `[classical, pq, kdf, mapping, length]`, the selected ML-KEM public key,
the selected classical public key and a 32-byte nonce. Both parties reject a
bundle whose configuration digest differs from their own. Bundles are ordered
lexicographically; ciphertexts break ties. Each ordered ML-KEM secret and
ciphertext belongs to the recipient of that ciphertext. RSA public keys are
encoded as the fixed-size unsigned big-endian modulus with public exponent
65537. For RSA, each ciphertext appends an RSA-OAEP-SHA-256 encryption of a
fresh 32-byte classical contribution to the ML-KEM ciphertext.

The transcript is the UTF-8 label `PQ-Secret-Exchange-v2`, the two ordered
bundles and their corresponding ciphertexts. Its SHA3-512 digest is the salt
for HKDF extraction from the two ordered ML-KEM secrets and the classical
ECDH secret. For RSA, the classical input consists of the two transported
contributions ordered by recipient, and both appended RSA ciphertexts are part
of the transcript. P-384 and P-521 contribute the shared point's x-coordinate.
For BLAKE3 KDF, the root is BLAKE3 in derive-key mode over `salt || IKM`,
with context `PQ-Secret-Exchange v2 root key`.

The chosen KDF derives output candidates using the distinct labels
`PQ-Secret-Exchange v2 output 0` through `... 127`, and a separate SAS value
using `PQ-Secret-Exchange v2 sas`. A candidate has enough bits for the selected
alphabet and length. Values outside the alphabet's exact range are rejected;
the first accepted value is converted to the specified number of characters.
Exhausting all 128 attempts is reported as an error. For HKDF each attempt is a
separate expansion subject to the 16,320-byte limit. For BLAKE3 each label is
the derive-key context and the root is the input key material. The first eight
bytes of the separate SAS value map to letters using each byte modulo 26.
This is an application-specific, experimental protocol; it is not compatible
with previous alpha versions and has not been independently audited.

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
checked in. ML-KEM, the classical curves, SHA-3/SHAKE, HKDF and BLAKE3 use
the bundled Noble implementations. The entropy
pool and protocol orchestration remain application-specific. To serve the
application locally from `web`, for example with Python:

```sh
python -m http.server 8000
```

Open [the application](http://localhost:8000/) or
[the browser tests](http://localhost:8000/tests/public-bundle.html). The test
page reports whether the tests passed or failed.
The [cryptography configuration tests](tests/crypto-configuration.html) exercise
all 24 ECC/ML-KEM/KDF combinations, RSA two-party exchanges, the output limits
and retries, replaceable Base64 and secure-random providers, configuration links
and a 3,000-character two-party exchange. RSA test categories are separated by
key size because 8192-bit generation can be slow.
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

### Selecting tests

Each test page lists its categories as links. Without a `category` parameter it
runs all categories. Select several with a comma-separated value or repeated
parameters, for example
[`public-bundle.html?category=configuration,layout`](tests/public-bundle.html?category=configuration,layout).
Unknown or empty categories fail explicitly. The browser `workflow` category
also runs the `configuration` checks because it builds on their application
state. The workflow tests involving keyboard focus require the test tab to be
in the foreground.

Choose categories based on the affected behavior, including dependent behavior
when a shared component changes:

| Change | Browser regression (`public-bundle.html`) | Other tests |
| --- | --- | --- |
| Configuration UI or preview | `configuration`, `layout` | Crypto `defaults`, `links` if defaults or links change; notices `configuration` for messages |
| Shared layout, output sizing or controls | `layout`, `workflow`, `completion`, `gallery` as affected | Relevant notice steps when their layout changes |
| Public bundle, ciphertext, exchange or reset flow | `workflow`, `happy-path`, `comparisons` | Crypto `matrix`, `two-party`, `mismatch`; notices `bundle`, `ciphertext` |
| Copy, paste or native sharing | `clipboard`, `sharing`, `configuration-sharing`, `exchange-notices` as affected | Notice steps containing the changed actions |
| Completion, result or verification display | `completion`, `happy-path` | Notices `completion` |
| Messages or translations | `exchange-notices`, `gallery`, and affected UI categories | Affected notice steps in both URL contexts |
| Algorithm wrappers or primitives | `primitives`, `happy-path` | Crypto `hkdf`, `matrix`, `two-party` as affected |
| RSA transport or live regeneration | `primitives`, `happy-path` | Crypto `rsa-3072`, `rsa-4096`, `rsa-8192`, `rsa-lifecycle` as affected |
| Base64 or secure-random provider | `primitives`, `happy-path` | Crypto `platform`, `two-party`; notices `configuration` for preview errors |
| Output alphabet, length, KDF or sampling | `configuration`, `layout`, `workflow` | Crypto `output-limits`, `retries`, `long-output`, `matrix`, `two-party` as affected |
| Configuration links or locking | `configuration`, `configuration-sharing` | Crypto `defaults`, `links`, `mismatch`; notices `configuration` |
| Test-category selection | Relevant test pages and categories | [Selection tests](tests/test-selection-tests.html), plus all-category runs |

The browser regression additionally has standalone `sharing`, `clipboard`,
`exchange-notices`, `comparisons`, `configuration-sharing`, `completion`,
`happy-path`, and `gallery` categories. Crypto categories also include `hkdf`,
`retries`, and `long-output`; notice categories are `configuration`, `bundle`,
`ciphertext`, and `completion`. A selected notice category still reports
scenarios requiring the other URL context. Run both contexts when those
scenarios are relevant. For cross-cutting changes, run all three pages without
a category filter.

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
- `libs/capi-*.js`: application-owned wrappers for external cryptographic
  algorithms. `capi-ecdh.js` covers the supported elliptic-curve exchanges;
  `capi-rsa-oaep.js` wraps the browser's RSA-OAEP implementation;
  `capi-sha2.js` and `capi-sha3.js` provide hash implementations;
  `capi-hkdf.js` and `capi-blake3-kdf.js` wrap the KDFs, while `kdf.js`
  selects between them. The current HKDF backend requires hash providers
  compatible with Noble's synchronous streaming hash interface.
- `libs/api-base64.js` wraps the browser's Base64 API; `encoding.js` exposes
  encoding and byte utilities. `capi-random.js` wraps the secure browser random
  source used by `entropy.js` and the application. Replacements must preserve
  the Base64 format and provide cryptographically secure randomness.
- [`libs/ext/`](libs/ext/): generated third-party bundles and licenses.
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

Web tags use `YYYY.MM.N-web-alphaN`, `YYYY.MM.N-web-betaN`, or
`YYYY.MM.N-web` for stable releases. Pre-release tags must point to a commit
reachable from `dev`; stable tags must be reachable from `main`.

[GitHub Actions](../.github/workflows/release-web.yml) builds ZIP and tar.gz
archives, each with a separate SHA-256 checksum file,
and deploys the most recently published web release to `unstable/` and the
most recent stable web release to the site root. The previous `stable/` path
remains available. Pushes to `dev` also update `dev/` with the current
development branch; deployments rebuild all paths together. The `github-pages`
environment must allow the `dev` branch and web release tags. The build checks
JavaScript syntax; browser tests run separately.
