# Persistent dependency download API (experimental)

Independent Python 3.10+ module, no DLR_UI, recorder startup, archive
extraction, executable invocation or third-party library requirements.

## API

```python
from pathlib import Path
from threading import Event
from dependency_download import DownloadSpec, DownloadProgress, download

pause, cancel = Event(), Event()
spec = DownloadSpec(
    "gyan-9.1-essentials-7z-github",
    "https://github.com/GyanD/codexffmpeg/releases/download/9.1/ffmpeg-9.1-essentials_build.7z",
    "835b9a733445ba7a56a37a26cf7bde84e2f3ce7da2a8ec984276bb2abb1b922c",
    36671021,
    {"github.com", "release-assets.githubusercontent.com"},
)
cache_dir = Path(installation_root) / "maintenance" / ".cache" / spec.source_id
path = download(spec, cache_dir,
                progress=DownloadProgress(print, pause, cancel))
```

The allowlist in the example is a candidate; actual live redirect hosts
must be verified. Supply an independent trusted exact size and SHA-256.
A digest from an untrusted download is not its own authentication.

Use maintenance/.cache/<source-id> for each pinned source inside
a trusted installation directory, outside extraction staging. Do not use
an arbitrary shared or network filesystem. The schema-2 cache contains:

- The persistent lock is outside the cache at
  maintenance/.locks/download-<source-id>.lock.
- download_state.json: source identity, hashed canonical URL, pinned size
  and digest, mode, strong ETag and hashed effective HTTPS host/path.
- blocks/000000.block etc.: persistent 1 MiB payloads (last may be smaller)
  plus bounded JSON header containing the state, index, length and
  payload SHA-256. Temporary .tmp files are not committed.
- archive.tmp: disposable assembly or sequential transfer, cleaned on
  subsequent invocation after cache identity validation.
- archive.verified: complete pinned-size and pinned-hash archive.

The previous experimental schema-1 archive.part is not silently migrated
or deleted; it needs separate deliberate cache management.

## Capability-selected modes

A fresh operation probes with Range: bytes=0-0 and identity encoding.
Exact 206 Content-Range, trusted total size, one-byte body and strong
ETag enable persistent mode. If the server ignores the probe and sends
a valid full 200 body, reuse that body in sequential mode; a valid 206
without a strong ETag is followed by a full sequential GET. A failed
connection or malformed protocol response is not evidence that resumption
is unsupported. If the full range is ignored before any blocks are
committed, a valid 200 body may safely be used sequentially. Once useful
blocks exist, do not silently downgrade and discard them.

Persistent mode receives contiguous missing ranges (no parallel transfers),
committing every completed 1 MiB block locally. Commit writes a self-
describing temporary block, flushes/fsyncs it, then publishes by same-
directory write-through rename on Windows (or replace and directory
fsync on POSIX). Recovery validates surviving blocks individually;
incomplete temp files are discarded, damaged/missing blocks are
downloaded again, including isolated middle blocks. Intact matching
blocks can reconstruct missing or unreadable central metadata. A
recognisable conflicting identity or incompatible schema requires
deliberate cache management rather than guessing. The cache uses local
checksums to detect corruption, not authenticate publisher data.

On normal storage, a crash during transfer should lose at most the
unfinished block, plus any independently damaged/uncommitted data.
Hardware failure, filesystem damage, device write caches and power
loss can invalidate more than one block or the whole cache. No absolute
durability guarantee. Actual Windows crash recovery remains to be tested.

Sequential mode has no per-block bookkeeping, and interruption removes
unverified bytes; a process crash can leave a temporary file that is
cleaned on next invocation. A new session without useful partial data
reprobes capabilities. UI should disable pause in sequential mode;
ordinary shutdown may still request pause and discard the unfinished
sequential transfer.

After assembly, verify the entire archive's trusted size and SHA-256,
including a fresh read of the staged output. Keep the blocks and the
verified archive until installation succeeds. If the assembled file
alone is damaged, independently intact blocks can recover it. A final
digest mismatch of the assembled data refuses installation and discards
invalid cache; do not retry or fall back automatically.

## Renewed signed URLs and identity

Every connection/reconnection starts at the canonical publisher URL,
with Cache-Control: no-cache; no signed redirect URL is persisted.
Redirect-target HTTP 401/403 is treated as a bounded transient failure,
so the next attempt resolves a fresh signed URL. This is not a claim
that every 401/403 is an expired signature. Every hop must be approved
HTTPS. Range/If-Range, exact 206 Content-Range, trusted total size,
matching strong ETag and effective host/path identity are required
before accepting resumed bytes. Rotating query signatures alone do not
invalidate blocks. Changed ETag, resource or range response preserves
existing blocks and requires explicit restart/retry decision. No
cross-mirror mixing or automatic migration across resource paths.

A strong ETag is not necessarily SHA-256. The engine does not download
the complete remote file merely to hash it before resuming, nor trust
an arbitrary server-supplied digest. Provider-specific verification of
published checksum metadata may be added when providers are integrated.
The pinned complete SHA-256 is mandatory before archive use.

## Ownership and outcomes

OS file locks prevent concurrent cooperative writers and are released
when the handle closes or the process dies. A hung owner still holds
its lock; a new writer must not bypass it. Trusted local parent
directories are not a security sandbox against hostile local processes.

- DownloadPaused: retain committed blocks; discard incomplete sequential data.
- DownloadCancelled: discard matching cache, then acknowledge cancellation.
- RestartRequired: preserve existing blocks; explicit restart=True discards
  only a matching recoverable cache.
- CacheBusy: another operation owns the cache.
- IntegrityError: refuse invalid complete data; no automatic fallback.
- DownloadError: other failure; preserve valid committed data when possible.

Four attempts per invocation (including the first), with a fixed
two-second interruptible reconnect delay. A successful attempt may make
multiple range requests and redirects. Selected transient HTTP statuses,
redirect-target 401/403 and interrupted transfers are retried; protocol
and digest errors are not. 30-second socket timeout, no overall elapsed
transfer deadline. DNS/TLS/headers, slow-trickle I/O and disk operations
can delay cancellation; no hard inactivity watchdog or heartbeat yet.
No Retry-After processing or configurable retry policy yet.

Progress snapshots retain phase, byte counts, attempt, elapsed and speed;
add mode (persistent/sequential/None) and bytes_committed. Downloaded
bytes may include an unfinished block, while bytes_committed represents
recoverable bytes. Progress is throttled normally, with forced phase
transitions and block-commit notifications. Resumed speed excludes
previously cached bytes. Phases: preparing, connecting, downloading,
retry_wait, assembling, verifying, completed, paused, cancelled, failed.
Completed means verified archive, never installed dependency.

The returned cache path still belongs to the cache; the eventual installer
must copy and independently rehash in private staging and coordinate
cache consumption/cleanup. Peak disk use includes blocks plus the
assembled archive and subsequent extraction. No startup, UI, CLI,
provider checksum lookup or repair integration yet.

## Testing

```powershell
python -m unittest discover -s tests -p "test_dependency_download.py" -v
python -m unittest discover -s tests -p "test_ffmpeg_archive*.py" -v
python -m unittest discover -s tests -p "test_lanzou_resolver.py" -v
```

42 offline cases mock transport with small synthetic blocks. Actual Windows
locking, write-through rename, real HTTPS redirect/range responses, pause/
resume and abrupt process termination need separate verification. The
existing FFmpeg installer and recorder startup remain unchanged.
