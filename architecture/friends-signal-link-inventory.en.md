# Windows libsignal link inventory experiment

Status: the source-built installed QA candidate passed on exact commit
`5ee3063f18115de081742e82acd6f67d0fc9c4d9` in
[run 49176269060](https://github.com/IlyaRusskikh/PawTalk/actions/runs/49176269060).
The newer ordinary-installer native composition step remains unverified on a
hosted runner. Dispatch the registered `Verify and package` workflow with
`component=client` and `friends_signal_link_qa=true` after any concurrent Client
run finishes; that workflow cancels older manual runs on the same branch.
These are opt-in Windows Client steps and do not activate Friends.

The experiment pins libsignal source commit
`68ba4f58a6c41553ac31c955d34d961b181e062b`, source archive SHA-256
`37fc8da102d0abee52692757fd6af7631c6837e5c22fc5e121aa88fe116ef8ec`,
Rust 1.98.1, and the attested npm Windows x64 `.node` SHA-256
`674b1d4c9b8c2b89d6fe4d0d59be520c37145e99421be10b7ada070b5fd728b3`.
It fetches the source, verifies the published byte and upstream attestation,
records the locked `libsignal-node` Windows feature tree, then independently
builds the crate with the source build script's release profile and core Windows
flags plus MSVC `/MAP` and `/VERBOSE:LIB`. It extracts and hashes the exact
upstream `node/build_node_bridge.py` and `bin/build_helpers.py` but does not
execute them: the upstream script prints its complete environment. This
experiment omits the upstream path-remapping flags produced by
`rust_paths_to_remap()` and uses Cargo's standard `CARGO_TARGET_DIR`; the
Windows runner's MSVC, NASM and protoc versions are recorded, not pinned to
Signal's original run. These differences prevent claiming an exact rebuild
from matching source and flags alone. The downloaded source archive is
extracted without three test-only symlinks unsupported by Windows tar; a build
requiring them must fail. The evidence artifact contains the full linker log,
final map, tool versions, PE dependencies, hashes, and an explicit byte-match
result. Source and build output are not committed or included in the Client.
The capture kills the command tree if a log exceeds its byte limit: 32 MiB for
the link log, 8 MiB each for fetch and the two Cargo trees, and 1 MiB for each
tool/version or PE report. A map over 32 MiB is rejected before upload. Thus
the evidence artifact is bounded to about 94 MiB; overflow fails the job and
preserves only the bounded diagnostic output.

`Cargo.lock` contains 613 packages for the whole upstream workspace (571
registry, four Git, 38 workspace/other), so listing it is not a linked-binary
inventory. The upstream release artifact includes Breakpad symbols that expose
some compiled source paths, including Boring and ring, but absence of a path
does not prove a component was absent. The npm binary's PE import table covers
dynamic Windows DLLs only. The retained upstream acknowledgments are broader
than one platform binary.

The rebuild is deliberately independent. Tool and dependency versions, path
remapping, and linker-map flags can prevent a byte-identical result. If its SHA-256
differs from the npm prebuild, the map and `/VERBOSE:LIB` log describe **only the
rebuild**, not the exact published `.node`. Even a byte match requires independent
review of archive members, native C objects, generated code and applicable
notices before the production dependency gate can close. The workflow never
prints a production PASS claim. The successful hosted source-built QA result
does not prove an ordinary installer or an active Friends release. The current
ordinary-builder path can include dormant native assets only from a fresh
same-run stage: it validates the source-built Signal binary and linker-map
receipt, the official MSVC SQLCipher/OpenSSL addon receipt, the pinned npm
runtime and exact copied bytes. The manual opt-in workflow then installs the
ordinary NSIS candidate and checks its byte inventory and native loading.
That new installed check is pending; no staged candidate is a release asset.

Separately, `qualify-msvc.ps1` currently runs `dumpbin /dependents` on the
SQLCipher/OpenSSL addon and rejects external crypto/SQLite DLLs. It does not
record static archive members or a link map, so that inventory remains open.
