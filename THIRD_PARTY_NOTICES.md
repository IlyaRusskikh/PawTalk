# Third-party notices

PawTalk's original source is AGPL-3.0-only (see `LICENSE`). This does not
relicense third-party components. Preserve their notices when redistributing.
Pinned npm dependencies and their license identifiers are in `package-lock.json`;
their original license files are installed by `npm ci`.

## Desktop and UI

The Windows Server Manager bundles the official CPython 3.14.10 embeddable
runtime under the Python Software Foundation License and included third-party
terms. Its original `runtime/LICENSE.txt` is distributed unchanged. Source:
https://www.python.org/downloads/release/python-31410/.
The native Manager host uses Go and golang.org/x/sys (BSD-style licenses);
the installer includes `GO-LICENSE` and `X-SYS-LICENSE`. Server archives retain
Go/LiveKit notices separately from the desktop Client.

- Electron: MIT, plus Chromium and other component licenses. Packaged builds
  include `LICENSE.electron.txt` and `LICENSES.chromium.html` alongside the app.
  Source: https://github.com/electron/electron (version in `package-lock.json`).
- React / React DOM: Meta Platforms, Inc. and affiliates, MIT.
  Source: https://github.com/facebook/react (versions in `package-lock.json`).
- LiveKit JS client: LiveKit, Inc. and contributors, Apache License 2.0.
  Source: https://github.com/livekit/client-sdk-js (version in `package-lock.json`).
- Transitive JavaScript components retain their licenses and notices in the
  packaged dependency tree. The frontend notices are also in `licenses/npm-runtime.txt`.

## Friends encrypted messaging candidates

Friends activation remains on HOLD pending exact native dependency,
corresponding-source and installed-client qualification. The root lock now
classifies `@signalapp/libsignal-client` 0.108.7 as a runtime dependency so its
notices enter `licenses/npm-runtime.txt`. The default Client package still omits
Friends native resources unless a same-run source-qualified stage is selected;
it never activates Friends merely because those assets are present.
Its matching Windows package is `@signalapp/libsignal-client-win32` 0.108.7;
both packages declare AGPL-3.0-only. The upstream license text from the exact
[`v0.108.7` source commit](https://github.com/signalapp/libsignal/tree/68ba4f58a6c41553ac31c955d34d961b181e062b)
is in `licenses/signalapp__libsignal-client.txt`. A byte-exact copy of its
`dist/acknowledgments.md` is retained in
`licenses/libsignal-client-acknowledgments.md`.
These acknowledgments cover more than the native components linked into one
platform build and are not a link-time SBOM.

The Friends encrypted store candidate is SQLCipher Community Edition 4.20.0
(`licenses/SQLCipher.BSD.txt`, from the [exact upstream source](https://github.com/sqlcipher/sqlcipher/tree/355d4db92d3404e71faa8088d071a71d767807f4))
with OpenSSL 3.5.9 (`licenses/OpenSSL.APACHE2.txt`, from the
[upstream release](https://github.com/openssl/openssl/releases/tag/openssl-3.5.9),
commit `45e844fa2a14ec92d146bd8f5778ac130b6625fb`).
The license files here are copied from those exact source archives without
modification. SQLCipher's bundled SQLite is public domain; see the upstream
`SQLITE_LICENSE.md` in the SQLCipher source archive.
The opt-in Windows source audit verifies the pinned archive SHA-256 values and
compares these license copies and libsignal acknowledgments byte for byte with
the extracted sources and installed npm package. The exact libsignal
[source archive](https://api.github.com/repos/signalapp/libsignal/tarball/68ba4f58a6c41553ac31c955d34d961b181e062b)
at the linked commit has SHA-256
`37fc8da102d0abee52692757fd6af7631c6837e5c22fc5e121aa88fe116ef8ec`.
That source-and-notice comparison alone does not establish native binary
provenance or the link-time dependency inventory.
The exact Win32 x64 prebuild in the pinned npm tarball has SHA-256
`674b1d4c9b8c2b89d6fe4d0d59be520c37145e99421be10b7ada070b5fd728b3`.
Signal's signed [release workflow attestation](https://github.com/signalapp/libsignal/actions/runs/45475493216/attempts/1)
identifies that byte as built by `.github/workflows/npm.yml` from
`v0.108.7` / `68ba4f58a6c41553ac31c955d34d961b181e062b`.
PawTalk's opt-in audit verifies the signature and pins that source and workflow.
Its PE table imports eight Windows system DLLs and has no delay imports.
This establishes an upstream build provenance claim, but not independent
reproducibility or the full set of statically linked native dependencies.

Before distribution of any Friends native binary, the release check must establish
the native dependencies and applicable notices for the exact shipped Signal and
storage addons, and provide corresponding source and build instructions for
those bytes. The source tags, npm lock and dormant staging receipt alone do not
prove that check.

## RNNoise audio processing

PawTalk includes the default RNNoise neural model and WebAssembly code from
`@shiguredo/rnnoise-wasm` 2025.1.5, generated from the package at build time.
The JavaScript audio adapter and streaming pipeline in `shared/` are PawTalk code.

- RNNoise: Xiph.Org Foundation and contributors; BSD 3-clause. See `licenses/RNNoise.BSD.txt`.
- rnnoise-wasm apps/client/windows/build/wrapper: Copyright 2021–2025 Takeru Ohta and Shiguredo Inc.; Apache License 2.0. See `licenses/rnnoise-wasm.APACHE2.txt`.
- Upstream: https://github.com/xiph/rnnoise and https://github.com/shiguredo/rnnoise-wasm.

The build script extracts the embedded WASM unchanged; it does not modify the model.
The original browser wrapper is not executed in the AudioWorklet.
No endorsement or affiliation with Krisp or Discord is implied.

## Embedded server and port mapping

- LiveKit Server 1.13.11: LiveKit, Inc. and contributors, Apache License 2.0. The official Windows binary and `apps/server/LIVEKIT-LICENSE` are bundled as resources. Upstream: https://github.com/livekit/livekit.
- `@silentbot1/nat-api` 0.4.9: Brad Marsden and contributors, MIT. See `licenses/nat-api.MIT.txt`. Used for temporary UPnP and NAT-PMP mappings.
- Go runtime and standard library: The Go Authors, BSD 3-clause. See the bundled `apps/server/GO-LICENSE`.
- SQLite and its Go driver (`modernc.org/sqlite`) store the chat ciphertext. See `licenses/go-runtime.txt` for their notices and those of the Go dependencies pinned in `apps/server/go.mod`.
- The DM Relay broker embeds NATS Server 2.15.3 and the Go client nats.go 1.55.0, both under Apache License 2.0. Their upstream licenses and applicable dependency notices are included in `licenses/go-runtime.txt`. [NATS Server source](https://github.com/nats-io/nats-server/tree/v2.15.3) · [nats.go source](https://github.com/nats-io/nats.go/tree/v1.55.0).

## Notification recordings

Current notification recordings feature Manya (Маня), the project owner’s cat, recorded on a phone and supplied for PawTalk under AGPL-3.0-only. See `sounds/sources.json` for checksums.

Historical notice (recordings replaced in this working tree): the previous seven notification recordings were edits of works by **Joseph SARDIN /
BigSoundBank**, dedicated under **CC0 1.0 Universal**:

- Join (approved variant B): https://bigsoundbank.com/meow-cat-13-s1901.html.
- Leave (approved variant A): https://bigsoundbank.com/meow-cat-2-s1890.html.
- Five purrs: https://bigsoundbank.com/cat-purr-s0436.html.

License: https://creativecommons.org/publicdomain/zero/1.0/.
This notice is retained for historical versions. Current asset provenance and
checksums are bundled in `sounds/sources.json` and `sounds/README.md`.

## Corresponding source

Release publishers must link the exact PawTalk source tag alongside each binary
and preserve upstream sources/notices for embedded components. LiveKit Server
source for the bundled version: https://github.com/livekit/livekit/tree/v1.13.11.
The npm lockfile and preparation scripts record reproducible dependency versions;
build instructions are in both root READMEs. Local recordings, credentials and
server keys are not part of corresponding source.
