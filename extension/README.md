# Milvago browser extension

One Manifest V3 source tree for Chromium browsers (Chrome, Edge, Brave, Vivaldi, Arc) and
Firefox. It talks only to the local Milvago agent, never to the server with credentials of its
own.

## Build and test

```bash
npm ci
npm test                            # Node's built-in test runner, no browser needed
node build-editions.js              # -> ../extension-community/ and ../extension-firefox-community/
node ../scripts/verify-community-package.mjs
```

`build-editions.js` assembles both packages from these sources: the Chromium one keeps the
public key that fixes its extension ID, the Firefox one carries its Gecko identity and update
channel. Never edit the generated directories; change the sources and rebuild.

## Drafts outside the catalogue

With dedicated DLP enabled, the network guard rejects a readable JSON
request on an uncatalogued private route when a top-level `input`,
`prompt` or `messages` field contains a string, object or array.
The existing multi-field heuristic still applies. A pending form
approval cannot authorize these requests. When collection is enabled,
the guard records the refusal separately without the draft text.
Other traffic can still pass, including status messages and opaque
requests outside the catalogue. This check provides partial coverage.

## Coverage in this edition

- **Capture** on ChatGPT and Claude: the package carries the adapters, catalogue entries and
  content-script matches of these two sites only.
- **Presence** of the other AI platforms listed in the signed detection catalogue
  (`known_platforms`): the host was reached, nothing of the page is read.
- **Model observation**: the model that answered is recorded. Deciding which model is allowed
  is an Enterprise capability; `model-rules.js` here is the Community contract, with no decision.

## Installing

Load the unpacked `extension-community/` directory from `chrome://extensions` (Developer mode),
or `extension-firefox-community/` from `about:debugging` in Firefox. Managed deployment by
browser policy uses the signed packages served by the agent.

## Preparing a first Chrome Web Store submission

From the repository root:

```bash
node extension/prepare-webstore.mjs community 0.7.45 .local/webstore
```

Version `0.7.45` is reserved for this first submission. Use a new reserved version for
different contents. The command reads the source files directly, applies the Community
provider restrictions and produces a ZIP plus a JSON inventory with SHA-256 hashes.
Existing output files are refused. It does not modify generated packages or upload anything.

The ZIP contains runtime assets only. It omits the local signing key, `manifest.key` and
the local update URL: Google assigns the store identity on the first upload. Upload it as
a draft using the Milvago Google publisher account, then obtain the item ID and public key
from the dashboard's Package tab. No private signing key is needed for this step.

The current MSI still deploys the local package. Do not deploy a store policy before the
new identity is explicitly bound to the native relay and installer, the item is available,
and a real policy installation has been qualified on a Windows machine outside a domain.
Keep the existing browser identities isolated during that migration. A manual store
installation cannot grant the MV3 `webRequestBlocking` capability used by this extension.

References: [first publication](https://developer.chrome.com/docs/webstore/publish),
[store identity](https://developer.chrome.com/docs/extensions/reference/manifest/key),
[blocking requests](https://developer.chrome.com/docs/extensions/reference/api/webRequest).

## Chrome Web Store API commands

The release helpers use Google's V2 API and Node.js built-ins. They never become part
of the browser package. Create an initial dashboard draft first: V2 cannot create an
item, edit its listing or change its visibility.

```bash
node extension/webstore.mjs init community .local/webstore
```

Edit `.local/webstore/webstore-config.json`: set the expected Google account email,
publisher ID, item ID and reserved extension version, and point `archive_file` and
`receipt_file` at the prepared ZIP and its JSON inventory. Paths are relative to the
configuration file. `webstore-config.example.json` documents the public fields; keep
real configuration and credentials outside version control.

Enable Chrome Web Store API in the Google Cloud project and download an OAuth client
of type **Desktop app** to `oauth-client.json` beside the configuration. Then run:

```bash
node extension/webstore.mjs auth .local/webstore/webstore-config.json
node extension/webstore.mjs check .local/webstore/webstore-config.json
node extension/webstore.mjs status .local/webstore/webstore-config.json
node extension/webstore.mjs identity .local/webstore/webstore-config.json
```

`auth` prints Google's authorization URL for the operator to open. It listens only on
`127.0.0.1` for three minutes, using random state and PKCE S256. The requested scopes
are `openid`, `email` and `https://www.googleapis.com/auth/chromewebstore`: the email
scope lets the helper verify the expected account before any Web Store operation.
Only the refresh token is saved, in a newly created local file; existing tokens are
never overwritten. No token or provider error body is logged. External OAuth apps in
Testing normally issue seven-day refresh tokens; finish production OAuth setup before
using this for unattended releases.

`check` validates the frozen ZIP, its inventory and the local configuration without
network access. Exit code 2 means required setup is incomplete or invalid. `status`
reads Google; `identity` saves a public identity document after checking that its RSA
key derives the configured item ID. It does not alter the native relay or MSI.

```bash
node extension/webstore.mjs upload .local/webstore/webstore-config.json
node extension/webstore.mjs submit .local/webstore/webstore-config.json
```

`upload` replaces the package in an existing draft after checking its hashes, version,
edition and the Google account/target. Do not upload the initial version again if it
was already uploaded in the dashboard. Async results remain pending; check `status`
before continuing. Mutating requests are never retried automatically. Google does not
expose a draft ZIP hash in `fetchStatus`, so serialize changes to each store item.

`submit` requests `STAGED_PUBLISH` with review enabled and warnings blocking. Approval
stages the item; this helper has no immediate-publication command. Complete the listing,
privacy disclosures, visibility and the native/MSI qualification before releasing it.

Focused checks, run inside the project's isolated test environment:

```bash
node --test extension/webstore-api.test.js extension/webstore-auth.test.js extension/webstore-package.test.js
```

Sources: [V2 API](https://developer.chrome.com/docs/webstore/api/reference/rest),
[desktop OAuth](https://developers.google.com/identity/protocols/oauth2/native-app),
[staged submission](https://developer.chrome.com/docs/webstore/api/reference/rest/v2/publishers.items/publish).

## Binding the native release to a Store identity

The default build keeps the local Chromium channel. For an explicitly selected
Store release, set `MILVAGO_CHROME_WEBSTORE_IDENTITY` to the absolute path of the
public JSON exported by `identity` before building every agent, relay, updater and
installer executable. Build scripts reject a different edition or a public-key/ID
mismatch. OAuth credentials must never be used as build inputs.

The MSI payload contains `extension-chrome-webstore-id.txt`; the packager must
compare this value with the identities reported by the actual copied binaries.
Chrome alone uses the Store ID and Google update URL; the other browsers retain
their local identities. Native Messaging allows the exact local and Store origins
of this edition. The transaction snapshots both identities before policy changes.
Changing or removing an existing Store identity requires an explicit migration.

Before packaging, `check-webstore-channel.mjs <identity.json> <edition> <version> <archive.zip>`
verifies the frozen ZIP and its receipt against the freshly built
Chromium directory. Runtime bytes, permissions and release versions must agree;
only Store signing/update fields and listing text differ. Do not reuse the reserved
Store version for changed runtime contents.

These source checks do not qualify a deployed release. Store availability, the
final MSI, a real policy installation outside a domain, the native exchange and
offline policy renewal still need their release qualification.

Focused channel tests: `node --test extension/webstore-channel.test.js`.
