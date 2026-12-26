# Official DLR core integrity — initial inventory and verification

D2c.3b.1. Independent of `config/DLR_Integrity.dat`. The official per-build document will be `config/DLR_CoreIntegrity.dat`, signed using the pinned recorder authority (see signed-documents.md). Do not regenerate it at startup.

## Core document body schema 1

Exactly schema (integer 1), build, inventory. Build contains exactly build_id (unique nonzero 32 lowercase hexadecimal characters, assigned before each frozen build), version (nonempty printable text <=128 characters), git_revision (nonzero 40 lowercase hex), target (windows-x64). The expected identity must ultimately be embedded in the frozen program, not read from the untrusted local document. Two builds of one source revision require different build IDs. Production build identity injection and release-side signing are not implemented yet.

Inventory uses the existing relative SHA-256 file records and directory list schema (size, sha256, files, directories), paths separated by slash. Required: DouyinLiveRecorder.exe, complete _internal including at least one file. Optional: complete Tools, LICENSE.DouyinLiveRecorder, README.DouyinLiveRecorder.md. Optional scopes present during publication become mandatory for that signed build. Exact matching includes unexpected files and empty directories inside protected trees. Scope names match the current package builder, except Tools which is planned. Any future immutable runtime resources outside these scopes must be explicitly incorporated before publication. Keep the same DLR core layout for standalone and combined packages; do not add Tools or DLR notices after signing.

Never recursively scan config, DLR_UI, node, ffmpeg, logs, downloads, backup_config or dependency caches. Reject unexpected root entries with common executable/library/script/archive suffixes; this is a conservative precaution, not complete DLL search-path or arbitrary-code protection. Other root files and directories are outside this inventory, including GUI-specific notices. Root entries with alternate spellings of protected scopes are rejected. Existing dependency inventory helpers refuse reparse points, special files and multiply-linked files in the protected scopes. File hashing checks detected changes; concurrent malicious modification is outside scope. Progress is reported per protected root file or tree, not a misleading aggregate percentage.

## API

build_core_body(root, identity): release-side snapshot, not an authenticated reference. Does not itself prove a genuine frozen executable, PE architecture, tested build, or correct packaging.
authenticate_core_body(document, identity): verify pinned signature, exact schema and expected build identity before inspecting installed protected bytes.
verify_core(root, document, identity): compare current protected bytes to authenticated reference; raise with structured missing/extra/changed paths on mismatch. Never write files, enroll a local baseline, or access the network.

Source development checkout policy, actual frozen build identity embedding, release-side key use/official signing, bounded online recovery, early main integration and full GUI pre-launch verification are outstanding. Tests use synthetic layouts and disposable keys pinned only in tests; no production key access. Core self-verification does not authenticate code already executed before the check. No real release is signed by this module.

## D2c.3b.2 — Frozen identity preparation

`build_identity.py` centralizes the identity schema; the tracked `_frozen_build_identity.py` is an empty source placeholder. Normal source execution has no release identity. A frozen build must contain a valid generated identity; missing/invalid identity now stops the new frozen program before ordinary recorder initialization. The existing external --stop handling remains first. The diagnostic --build-identity prints only the embedded JSON and exits, without starting recording, installing dependencies or reading local manifests. It is not proof of authenticity and must not be used by the GUI to execute an unverified recorder. The core signature gate is a later integration step.

`python tools/prepare_frozen_source.py --work-root <existing external build staging root> --version <release version>` requires a clean checkout and exports only the selected Git commit via git archive into a new DLR_Build_<UUID>/source directory. It replaces the placeholder only in the export and writes an adjacent build-identity.json for release tooling. No private information or ignored files are copied. The version is explicitly operator-supplied; the existing upstream display version is unchanged. The source export is preparation only, not a PyInstaller invocation or evidence of a compiled/tested/signed release. Each actual compilation attempt must start with a fresh export and unique identity; do not reuse a staging export to rebuild. A later builder will enforce the compilation workflow and record the executable hash. The GUI must authenticate the signed inventory and installed executable before any execution. Test with `python -m unittest discover -s tests -p "test_build_identity.py" -v`; staging tests use temporary Git repositories and do not touch the actual checkout.

Git archive can apply checkout line-ending conversion when core.autocrlf or attributes are configured. The committed placeholder is still checked against its exact canonical LF bytes; the exported placeholder accepts only those exact bytes or their complete CRLF representation. Any other change is refused. This exception is limited to the unsigned source-staging placeholder; signed-document authentication and core file hashing remain exact-byte operations. Tests explicitly cover LF and CRLF exports and a changed exported placeholder.

## D2c.3b.3 — Release-side candidate approval and signing

`tools/sign_core_release.py candidate --distribution <isolated distribution> --identity <build-identity.json> --output <external candidate.json>` snapshots the protected layout and records an unsigned inventory fingerprint. It does not execute the recorder or establish that the identity is actually embedded. Test the exact final distribution, independently compare the embedded identity during the trusted build process, and record the approved candidate SHA-256 separately. Do not approve a fresh snapshot merely because a previous approved one differs.

`tools/sign_core_release.py sign --distribution <same distribution> --candidate <candidate.json> --approved-sha256 <separately recorded digest> --vault-root <mounted private vault> --key-directory <DLR production directory>` requires interactive build-specific confirmation. It checks the candidate's exact bytes, strict body schema, vault production metadata, public PEM and decrypted private key against the embedded official DLR authority. It requires the complete protected distribution still to match the approved inventory, signs only that body, verifies the signature and installed core before publishing config/DLR_CoreIntegrity.dat, and verifies again from disk. Publication uses a same-directory temporary file and no-replace rename on Windows (exclusive link on POSIX tests). Existing outputs are never intentionally overwritten. If post-publication verification fails, do not distribute the output; investigate the retained evidence. Caller must control the build tree and prevent concurrent changes. No private information is printed or placed in the distribution; only the signed inventory is public. The CLI currently supports vault credentials only; manual-key mode remains a future option. The output config directory must already exist. No actual frozen build, release approval or official signing has been performed. The tool cannot independently attest to build provenance, correct embedded identity, test completeness or encryption of the mounted vault; these are operator/build pipeline obligations. Do not run this CLI for production until the frozen build workflow is integrated and tested.

Regression: `python -m unittest discover -s tests -p "test_core_release.py" -v`. The suite uses temporary synthetic distributions and disposable keys; test metadata marked production is strictly a fixture under a mocked pin. No official private key or actual VeraCrypt mount is required.

## D2c.3b.4 — Exact-build reference recovery

`core_recovery.ensure_core_reference(root, identity)` requires exclusive installation-root ownership (startup integration pending). A valid local reference is used offline; a mismatch of protected core bytes is fatal without online refresh. Missing or invalid signed reference may be recovered only from the proposed official release asset URL `https://github.com/asterazur/DouyinLiveRecorder/releases/download/dlr-core-<build_id>/DLR_CoreIntegrity.dat`. This tag/asset naming convention must be implemented in publication tooling; no asset currently exists. HTTPS certificate verification stays enabled, redirects are restricted to GitHub and listed GitHub asset hosts (max four), no automatic netrc/environment proxy credentials, no compression, bounded response size, connect/read timeouts and a best-effort 120-second elapsed deadline checked between operations. The latter is not a hard interruption of a blocked network call. No latest-build fallback, no private credentials, no retry loop. Proxy support for restricted networks is not yet integrated.

A downloaded reference must match the pinned official signature, expected build identity AND complete installed core before local changes. Existing invalid regular files are moved intact to a unique recovery directory inside config; unsafe or unreadable paths are refused. Publish with the existing atomic write-through helper and verify again from disk. If publication fails after moving the damaged reference, the preserved copy remains and a later attempt can recover the missing reference. Caller owns the tree; no protection against concurrent adversarial modification. The signed reference is never generated from the installed bytes. No repair of program files is attempted. Regression: `python -m unittest discover -s tests -p "test_core_recovery.py" -v`. Disposable signatures and mocked HTTP; no production key, network or published asset required.


### Early production admission

Normal main.py takes the OS lock on `maintenance/.locks/runtime.lock` relative
to the canonical installation root before opening the authenticated control listener or
verifying the frozen core. A second cooperating process refuses admission;
a different root has an independent lock. The lock filename persists and
the process retains its handle until exit. A stale filename is not evidence
of a live recorder. Do not remove it. Source development remains separate:
it acquires ownership but has no signed frozen identity. The frozen
identity diagnostic and external stop client do not acquire ownership.
Failure to establish control is a startup failure, not a degraded launch.

### Coordinating with standalone DLR on Windows

DLR creates and checks both directories itself, one level at a time. No
launcher, installer or pre-existing lock file is required. Each cooperating
maintenance tool may reserve a stopped installation by taking the same lock.
Use a plain local file, open or create without truncation, permit shared reads
and writes, then take a nonblocking exclusive lock on byte zero, length one.
Keep the handle open throughout the operation. Refuse work on any failure.
Close it to release. Never delete or replace the lock or its parent directories.
A failed attempt does not stop a running recorder. Use the authenticated stop
client separately if appropriate, then acquire ownership before changing files.

For a core repair acquire repair, runtime and startup in that order, then
archives only when needed. Release in reverse order. A GUI launch probe
releases its handle before spawning DLR. DLR always arbitrates actual startup.
This protocol covers cooperating processes while alive. Durable recovery
after an interrupted repair is a separate concern.

Frozen core verification/recovery precedes ordinary recorder imports and
runtime validation. Early stop is observed by the integrity progress
callback and checked again before runtime readiness. Startup emits additive
runtime_startup_progress, runtime_core_verified, and runtime_startup_failed
events, or runtime_stopped on a cancelled startup. The existing GUI is not
yet wired to consume the new progress/failure events. This stage does not
yet replace the old separate Node/FFmpeg selection with the dependency
coordinator, nor provide an interruptible interactive URL prompt or
interrupt a blocking legacy proxy request immediately. The ownership lock
coordinates cooperating processes; it is not protection against hostile
filesystem modification or a legacy binary that ignores the lock.


### D2c.5a — External build staging discovery

The staging root is still required to be outside the recorder checkout and all genuine enclosing Git repositories. Git discovery now distinguishes an unrelated ordinary `.git` directory (such as Microsoft Git-interface preferences containing only `ms-persist.xml`) from a repository. Only the normal Git discovery miss in the C locale is accepted; unexpected errors, malformed gitfiles, suspicious incomplete repository metadata and unsafe marker entries fail closed. Explicit repository overrides must be unset; discovery ceilings cannot hide an enclosing repository. No existing preference files are modified. The committed export, clean source and unique build identity requirements are unchanged. Regression: `python -m unittest discover -s tests -p "test_build_identity.py" -v`.
