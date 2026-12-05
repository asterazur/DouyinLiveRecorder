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
