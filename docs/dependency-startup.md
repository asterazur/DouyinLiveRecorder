# Startup dependency coordinator (D2c.2b)

Historical stages are recorded below; the final production policy and
verified replacement sections supersede earlier descriptions.

Originally this module was an intermediate, independently testable coordinator;
main.py did not yet invoke it. The caller must establish trusted core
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

Before repair moves an existing component, it rechecks the approved state
under destination and publication locks. The verified replacement procedure
below describes the swap and recovery.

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

Leave a value empty to use automatic local discovery and cache lookup
before network acquisition.
Paths are literal, unquoted, and may contain spaces and percent signs.
Relative paths are resolved against the installation root. Use an external
directory or maintenance/archives. Keep ZIP and 7z files out of the signed
core root because the core policy rejects root archive files.
Avoid managed node, ffmpeg, config, Tools, _internal, cache and lock trees.

The exact pinned Gyan essentials ZIP or 7z and official Node ZIP are
supported, regardless of filename. A local 7z needs the approved 7zr tool;
a local ZIP uses ZIP extraction even when that tool is present. A configured
missing, invalid, wrong-version or corrupt archive fails closed, without
falling back to the network. A working registered runtime is reused without
checking its configured archive. An existing damaged dependency still
requires independent repair approval. The local archive is checked against
compiled size/hash pins before any approved removal and again during private
staging. Normal extraction, compatibility, publication/readback and local
manifest enrollment apply. The original user archive is not consumed or
deleted, and no downloader cache is needed for local acquisition.

The manifest reference is pinned_archive, with the canonical catalogue
identity for those bytes, not a claim that the file was actually retrieved
from that URL. This is distinct from authorized_manual enrollment of an
already extracted, unregistered distribution. No new GUI controls yet.


### Authenticated, single-use startup authorization

The production recorder creates a single pending request for a dependency
decision or invalid manifest recovery. Request IDs are random, unique to
the operation and never persisted as approvals. The local control
descriptor's existing protocol version 1, PID, instance ID and token
authenticate the request. The following additive commands are supported:

- dependency_status: returns accepted, pid, instance_id and pending
  (null if no request, otherwise request_id, component, status, reason,
  choices, timeout_seconds).
- dependency_decision: requires request_id and decision in addition to
  the ordinary authenticated request fields. Accepted acknowledges only
  that the choice was recorded; it does not assert installation success.

Unregistered dependencies offer manual, repair or abort. Manual permits
execution of the supplied local distribution before enrollment; repair
preserves the old directory and installs a pinned archive. Damaged or
marked dependencies offer repair or abort only. Invalid regular manifest
offers recover or abort. A single explicit choice is used, not two
successive prompts. No request on missing or ready dependencies. Abort,
invalid choices, timeout (300 seconds, a provisional Alpha1 default),
shutdown and stale requests never implicitly approve another action.
Shutdown remains available while approval is pending. The server bounds
the complete incoming line read to two seconds to prevent an indefinitely
slow client from holding the listener. As before this is a same-user
cooperating local control channel, not a privilege/security boundary.

The additive runtime_dependency_authorization_requested event includes
the request fields, runtime_pid and instance_id, without token. GUI
clients should check the live pending request before displaying or
submitting a choice. Existing shutdown requests remain compatible.
There is no GUI requester in this commit. From another terminal in the
same recorder installation, use:

    python main.py --dependency-status --pid <PID>
    python main.py --dependency-decision --pid <PID> --instance-id <ID> --request-id <ID> --decision repair

For a frozen distribution replace python main.py with the trusted
DouyinLiveRecorder.exe. The status/decision clients never acquire runtime
ownership or perform recovery themselves. No interactive stdin reader
is added. The existing GUI may not yet handle a pending startup decision;
its requester and readiness/watchdog integration are still required.


### Alpha1 consensus and retained archives (first implementation stage)

The agreed production direction is automatic dependency installation,
repair and manifest reconstruction from independently pinned evidence.
Unregistered distributions are to be replaced automatically unless the
user specifically requests manual enrollment. DLR_UI core repair of DLR
requires user confirmation; DLR may not run under DLR_UI until verified,
and repair is offered at each startup. The archive lookup preserves the existing authorization callbacks.

For installation, check an explicitly configured archive first, then
maintenance/archives, the verified download cache and finally the pinned
network source. The scan uses size and SHA-256. It leaves unrelated or
invalid files untouched. Only compatible catalogue formats are considered (7z requires
an available extractor). An invalid explicitly configured path still
fails rather than silently switching sources. Ready dependencies do not
need any archives or cache access.

Under maintenance/.locks/archives.lock the writer repeats the complete
fingerprint search before choosing a free filename. Renamed and extensionless
files qualify. Subdirectories are ignored. A complete readable digest mismatch
is an ordinary miss. If no verified alternative exists, an unreadable candidate
stops acquisition. Cancellation never authorizes a download.

The writer stages bytes privately inside maintenance/archives. It hashes,
flushes and verifies the copy before publishing by non-replacing rename.
It verifies the published file again. The writer reuses matching files
and adds a suffix when another file already occupies the preferred name. Cache cleanup remains conditional on successful install.
If retention fails, startup fails and the verified cache remains for retry.
If install fails after retention, both copies can be available. The next
startup can use the retained copy without downloading. Explicit external
user archives are not duplicated or deleted. No eviction or automatic
deletion of retained archives is implemented. An unsafe archives directory
is refused. The local archives directory and cache must not be packaged.


### Archive-based integrity reconstruction

The separate reconstruction mechanism takes a compiled catalogue source
and its local archive. It requires lifetime/startup ownership and holds
destination/publication locks. The local manifest must already be valid
or absent; invalid-manifest preservation occurs separately. It copies and
SHA-256 verifies the archive into a private reference stage, extracts
using the production installer's layout rules, checks pinned key files
and computes full SHA-256 inventory including directories. It does not
execute reference-stage binaries. An unregistered, unmarked installed
dependency may be enrolled only if the complete installed inventory
matches this reference before native compatibility tests, and still
matches afterward. Mismatch or compatibility failure returns no runtime
and writes no baseline. Unsafe paths, bad archive, I/O errors and
cancellation fail closed. Existing enrolled records are not overwritten.
The manifest transaction retains other records and checks readback.
Reference extraction uses temporary space approximately equal to the
archive plus unpacked distribution; the original archive and installation
are not replaced. This mechanism is not yet invoked automatically during
startup; acquisition/automatic repair integration is the next stage.


### Production automatic recovery policy (agreed Alpha1)

main.py explicitly enables automatic_recovery. The low-level coordinator
continues to support its previous explicit-approval API when this mode
is not selected. Production automatically preserves malformed regular
dependency manifests, and compares unregistered installations with
independently verified reference archives before any native execution.
Exact matching and compatible installations are enrolled without
replacement. Mismatches and already enrolled damaged/marked installations
use pinned replacement and timestamped removal, without a requester.
Unsafe references, I/O errors, cancellation and unavailable trusted
archives stop startup. No automatic trust in observed local bytes.

For replacement or reconstruction of an existing component, acquisition
of the verified archive (configured, retained, or downloaded) precedes
renaming its directory. A newly acquired archive is retained and verified
before cache cleanup; the retained archive remains even if later repair
fails. Full preparation and verification now precede removal (see below).
No automatic deletion of removed installations. The new policy makes no
changes to source fallback rules.

A user can specifically request manual enrollment on a launch with
--manual-dependency ffmpeg and/or --manual-dependency node. This invokes
the authenticated requester for the selected unregistered component;
it does not itself approve running the supplied binaries. Already ready
or missing components follow the usual policy; a damaged/marked selected
component is refused, not manually rebaselined. Ordinary startup does
not wait for decisions. An exceptional requester has no default timeout
(timeout_seconds is null); it remains cancellable by authenticated stop.
Finite timeout remains an optional API setting for tests or other callers.
GUI controls and native integrated validation are still outstanding.


### Verified replacement before directory swap

This supersedes the earlier backup-before-installation procedure, for
both automatic and explicitly approved replacement. The existing pinned
installer first completes extraction, validation, publication/readback
and enrollment in a private same-volume replacement root. The full
recorder runtime compatibility probe and another inventory comparison
must pass there. Only then is the verified distribution moved to
ffmpeg_new or node_new (a numbered suffix is used if occupied). The
candidate is read back against the trusted staged inventory, and the old
component is reassessed before the last cancellation check.

A persistent incomplete-publication marker is written before moving the
old component to its unique timestamped removal directory. The candidate then moves
to the normal component name. The new distribution is read back and
enrolled in the real manifest; only successful enrollment clears the
marker. Late cancellation does not interrupt this publication sequence.
These are two separate renames, not an atomic exchange. If the second
rename fails, restoration of the original name is attempted without
overwriting anything; the marker remains. If the process crashes during
the swap, a subsequent startup must verify/repair again. It never trusts
a stale _new directory or deletes any removed installation. Preparation
failure, including lack of temporary disk space, leaves the original at
its original path. This does not make the old compromised runtime safe
to execute. Temporary replacement roots and collision-safe candidates
may survive an interruption; normal startup never adopts their contents.

Preserve displaced components under maintenance/removed_dependencies/
on the installation volume. Check each parent for unexpected file types or
reparse points before the move. Keep the candidate and incomplete marker
at the recorder root. An unsafe or inaccessible removal location stops the
swap. Never fall back to copying or deleting a runtime.

Use ffmpeg_removed--yyyyMMdd-HHmmss.fffnZ or node_removed--yyyyMMdd-HHmmss.fffnZ.
Sample UTC once. The three f digits are milliseconds and n is the first
free counter from 0 through 9. If all ten names exist, stop before marking
or moving the original and retain the verified candidate.

If activation fails, attempt a non-replacing rename back from the exact
removal path. If another destination appears, preserve it and the displaced
tree. Keep the marker even after successful restoration. A marked runtime
requires repair before selection. If the destination is missing at restart,
perform a fresh pinned install with protected readback. Never search removed
trees or stale candidates for executable code. No automatic cleanup runs.

runtime_dependency_removed reports component and removed_path only after
the old directory has been displaced and remains at that path. It does
not assert activation success. Manifest preservation has its own event,
runtime_dependency_manifest_preserved, with preserved_path. Both events
include runtime_pid and instance_id. The old runtime_dependency_backup
event is retired; genuine configuration and signing backups are unchanged.

Manual enrollment accepts a space-separated list:
    python main.py --manual-dependency ffmpeg node
The single-component and repeated-option forms remain valid; unknown
or empty selections are errors. No persistent authorization is created.

### Python maintenance ownership

The recorder uses maintenance/.cache/<source-id> for resumable data.
Persistent files under maintenance/.locks coordinate startup, archives,
manifest updates, install-<component>, publish-<component> and
download-<source-id>. Each name ends in .lock. A file alone indicates
no ownership. Never remove these files during cleanup.

The source lock covers acquisition, consumption and successful cleanup.
Failures in the consumer leave verified data available for retry.
Only direct children of maintenance/archives may be selected manually
from within maintenance. Automatic discovery uses this directory exclusively.
Displaced dependencies remain in maintenance/removed_dependencies/.
