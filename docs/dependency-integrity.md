# Portable integrity foundation (D2c.1)

A component inventory records relative file paths, sizes, SHA-256 hashes
and directory inventory. The caller must explicitly select a protected
tree, not the recorder root containing mutable configuration and logs.
The versioned config/DLR_Integrity.dat format supports core, node and
ffmpeg records independently. AES-256-GCM uses PyCryptodome (already a
dependency), a public application key and a fresh random nonce; this
detects accidental or casual changes, not a determined adversary.
It remains portable across computers. Missing and invalid manifests
are distinct; no automatic baseline enrollment occurs in this module.

Pinned Node and FFmpeg installs snapshot staged files and compare the
published files by SHA-256 before reporting success. Node additionally
retains its archive-inventory/CRC readback. A sibling marker is written
with file flush and write-through replacement before rename, under a
publication lock shared by standalone and coordinated installers.
Publication/readback failures retain the destination and marker; a
coordinated failure retains the verified archive. A marked existing
dependency is rejected by runtime selection before executing it.
A marker without a destination permits a protected retry. Legacy
unprotected installs cannot clear an incomplete marker.

Late cancellation after rename does not interrupt readback. File flush,
write-through rename and readback do not guarantee survival of media
failure or power loss. A stale marker is conservative, not proof of
corruption. Locks coordinate cooperating installers, not hostile
concurrent modifications.

Pinned installer callers may explicitly enable enroll_manifest=True.
After successful publication readback, the installer commits the verified
component record to config/DLR_Integrity.dat under a shared manifest lock
and authenticates the saved file by reading it back. Only then can it
remove the publication marker and permit cache cleanup. An invalid existing
manifest is preserved and enrollment failure leaves the dependency marked.
The caller must create config first. The lock order is destination, cache,
publication, manifest; no reverse acquisition. Standalone installer tools
retain opt-out by default. verify_dependency_inventory checks an existing
baseline without running executables or updating the baseline.

Next: connect the startup coordinator, trustworthy frozen-build inventory
and authorized repair. main.py does not yet invoke enrollment or comparison,
and incomplete legacy installations with no marker are not retroactively
identified.
Manual baselines must be explicitly authorized, and a missing/invalid
manifest must never silently bless installed files. Core inventory must
be supplied by the release build, excluding runtime/user data.
