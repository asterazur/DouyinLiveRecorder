# FFmpeg archive installation API (experimental)

The independent Windows x64 installer in `ffmpeg_archive.py` does not
require DLR_UI or initialise the recorder. Use only a trusted independently
established archive SHA-256. The presence of a licence file does not
establish complete redistribution compliance.

## Python interface

```python
from threading import Event
from ffmpeg_archive import (
    ArchiveCancelled, ArchiveError, InstallProgress,
    install_from_archive, install_from_https, console_progress,
)

cancel = Event()
progress = InstallProgress(console_progress, cancel)

# Supply a trusted ZIP, expected SHA-256 and an absent ffmpeg directory
# whose parent already exists.
try:
    version = install_from_archive(zip_path, expected_sha256, destination,
                                   progress=progress)
except ArchiveCancelled:
    # Intentional cancellation: do not retry or fall back automatically.
    pass
except ArchiveError:
    # Report installation failure.
    raise
```

Use a new InstallProgress per operation. Another thread can call
`cancel.set()` to request cancellation. The HTTPS function accepts the
same optional progress argument and requires an explicit host allowlist,
including any permitted redirect destinations.

The callback receives a fresh dictionary on the installer thread:

- phase: semantic stage identifier
- bytes_processed: bytes processed in this phase, or None
- bytes_total: known phase total, or None
- elapsed_seconds: monotonic elapsed operation time
- phase_elapsed_seconds: elapsed time in current phase
- bytes_per_second: average for the current phase, or None

Progress is normally throttled to one update per second; stage transitions
and forced final updates bypass throttling. Callback exceptions are isolated
from the installer. No signed URL, token or credential is included.
Callbacks should return promptly. Clients must not assume progress reports
arrive periodically when I/O is blocked; there is not yet a heartbeat.
Use the last phase and local elapsed time to show waiting status.

Phase identifiers currently include preparing, connecting, copying,
downloading, verifying, inspecting_archive, extracting, validating_layout,
validating_architecture, validating_version, validating_encoders,
publishing, completed, cancelled and failed. The copying/downloading
phase computes SHA-256 as bytes are staged; verifying compares the digest.

HTTPS transfers have a 3,600-second elapsed-time budget (including redirects)
and a 30-second socket timeout. The elapsed budget is checked between reads
and around connection attempts, not enforced as a hard wall-clock deadline.
The longer budget permits slow active downloads; archive size and trusted
SHA-256 verification are unchanged. No automatic retry or resumption is provided.

Cancellation is cooperative at safe checkpoints. A blocked network
operation can delay acknowledgement; the socket timeout is not an
absolute cancellation latency guarantee. Validation commands are polled
and only the installer-owned child can be terminated. Once final
publication begins, a cooperative cancellation does not undo a successful
installation. Terminal notifications normally follow staging cleanup.
No automatic retries, resumable download cache, recorder runtime-event
integration or local control protocol extension are provided yet.

## Standalone console testing

```
python ffmpeg_archive.py --archive PATH --sha256 TRUSTED_HASH --destination NEW_FFMPEG_DIR
python -m unittest discover -s tests -p "test_ffmpeg_archive*.py" -v
```

The CLI reports progress and handles Ctrl+C cooperatively (exit 130 on
cancellation). Installation is Windows-only and never replaces an existing
destination. The source ZIP remains unchanged.

This is an experimental Python interface, not yet the public cross-process
runtime event/control protocol. Its tests and real Windows cancellation
behaviour must be verified before startup integration.
