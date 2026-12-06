# Startup dependency coordinator (D2c.2b)

This module is an intermediate, independently testable coordinator;
main.py does not yet invoke it. The caller must establish trusted core
inventory and exclusive recorder lifetime ownership before invoking it.
The startup transaction lock only serializes cooperating startup calls,
not other running recorders or external tools.

Authenticate existing manifest before installation. Invalid/inaccessible
manifest is a global failure and is preserved. Missing component is
installed from the pinned source; a marked, unregistered, modified or
functionally invalid existing component needs explicit repair approval.
No unregistered or hash-mismatched binary is executed. A valid enrolled
component is hashed before its runtime test, and is not reinstalled.
Automatic enrollment is enabled in the pinned installer calls.

Repair rechecks state under destination and publication locks before
moving the exact component to a same-parent timestamped, non-replacing
backup. No automatic deletion or rollback. The backup is preserved if
replacement fails. Only one affected component is moved; other manifest
records survive. Manual acceptance/enrollment and invalid-manifest recovery
require separate explicit policy and are not implemented yet.

FFmpeg is prepared before Node. Choose an explicit catalogue source;
default to GitHub 7z if a supplied extractor passes its pin, otherwise
GitHub ZIP only when no extractor was supplied. No silent mirror switch,
including on pause, integrity error or invalid extractor. Production
Tools path, alternate-source requests and early shutdown/progress controls
remain to be integrated. Installer cache/staging cleanup warnings are
currently handled by their existing infrastructure.


### Production coordinator wiring

The lifetime owner now calls prepare_dependencies after the frozen core
gate (or explicit source-development gate) and before ordinary recorder
imports. Both runtimes must be ready before binding. The Node binding
reuses the coordinator's validated local runtime; FFmpeg/FFprobe use the
returned absolute paths. Tools/7zr/7zr.exe is selected only when present
with plain directory/file entries; the coordinator checks the pinned
extractor before 7z installation. A genuinely absent tool allows ZIP.
Normal lifetime stop pauses downloads and retains verified blocks; native
installation and verification still observe cancellation. Additive startup
progress and action-required events are emitted with the instance ID.
The production authorization requester, manual enrollment and invalid
manifest recovery are not yet integrated: unapproved actions fail closed.
No GUI event reader or actual frozen smoke is supplied by this stage.


### Explicit recovery policies

The coordinator supports authorize_manual(Assessment) and
authorize_manifest_recovery(reason), both requiring literal True.
Manual enrollment is only for unregistered, unmarked dependencies, never
a damaged or incomplete enrolled runtime. Approval is permission to
execute the locally supplied runtime, not publisher authentication.
Under destination/publication locks, full SHA-256 inventory before and
after native compatibility validation must agree; the manifest transaction
preserves other records and checks readback. A failed manual probe does
not automatically trigger repair. No baseline is written before approval
and validation. This is not a sandbox for untrusted binaries.

A malformed regular manifest can be recovered only with explicit consent.
The exact original is preserved in a unique config/DLR_Integrity.invalid-*
directory, then all existing dependencies become unregistered until
independently enrolled. A valid legacy core record is retired, with the
original encrypted manifest copied to DLR_Integrity.legacy-* and the
dependency records retained; no local core record authenticates DLR.
A dependency record with a build reference is invalid for startup.
Unsafe/inaccessible filesystem paths are refused, not treated as corruption.
For an oversized corrupt reference, inspection reads a bounded prefix and
compares file identity, size and mtime; preservation moves the entire file.
These are cooperating-owner safeguards, not adversarial TOCTOU protection.

The callbacks are forwarded by EarlyStartup but not yet bound to the
production authenticated requester. Until then no user-dependent action
is automatically approved in main.py.


### User-supplied pinned archives (offline acquisition)

In config/config.ini:

    [Dependencies]
    ffmpeg_archive = D:\Dependency archives\ffmpeg-9.1-essentials_build.7z
    node_archive = D:\Dependency archives\node-v24.22.0-win-x64.zip

Either value may be empty (automatic download for that dependency).
Paths are literal, unquoted, and may contain spaces and percent signs.
Relative paths are resolved against the installation root. Use an external
directory or an ordinary subdirectory such as archives, not a ZIP or 7z
directly in the signed core root (core policy rejects root archive files).
Avoid managed node, ffmpeg, config, Tools, _internal, cache and lock trees.

The exact pinned Gyan essentials ZIP or 7z and official Node ZIP are
supported, regardless of filename. A local 7z needs the approved 7zr tool;
a local ZIP uses ZIP extraction even when that tool is present. A configured
missing, invalid, wrong-version or corrupt archive fails closed, without
falling back to the network. A working registered runtime is reused without
checking its configured archive. An existing damaged dependency still
requires independent repair approval. The local archive is checked against
compiled size/hash pins before any approved backup and again during private
staging. Normal extraction, compatibility, publication/readback and local
manifest enrollment apply. The original user archive is not consumed or
deleted, and no downloader cache is needed for local acquisition.

The manifest reference is pinned_archive, with the canonical catalogue
identity for those bytes, not a claim that the file was actually retrieved
from that URL. This is distinct from authorized_manual enrollment of an
already extracted, unregistered distribution. No new GUI controls yet.
