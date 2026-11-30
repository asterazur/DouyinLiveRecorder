# Persistent dependency download API (experimental)

Independent Python 3.10+ module, no DLR_UI, recorder startup, archive
extraction, executable invocation or third-party library requirements.

## API

```python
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
path = download(spec, cache_dir,
                progress=DownloadProgress(print, pause, cancel))
```

The allowlist in the example is a candidate; actual live redirect hosts
must be verified. Supply an independent trusted exact size and SHA-256.
A digest from an untrusted download is not its own authentication.

The caller chooses a dedicated local cache per exact source/asset,
inside a trusted installation directory, outside extraction staging.
Do not use an arbitrary shared or network filesystem. The cache contains
archive.part, download_state.json and a persistent download.lock file.
State is written atomically before body bytes, with source identity,
hashed source URL, hashed effective HTTPS host/path, size, digest and
strong ETag (when present). Signed URLs and redirect query strings are
not persisted in clear text. The partial file length is authoritative
for resumption; final size and digest are recomputed over the whole file.
OS file locks prevent concurrent cooperative writers and are released
when the handle closes or the owning process dies. Do not remove the
lock file while an operation may be using it. The trusted local parent
is not a security sandbox against hostile local processes.

- DownloadPaused: keep cache; new invocation resumes when safe.
- DownloadCancelled: discard matching cache, then acknowledge cancellation.
- RestartRequired: retain cache; do not silently restart. Explicit
  restart=True discards only a valid matching cache; malformed/mismatched
  metadata requires separate deliberate cache management.
- CacheBusy: another operation owns the cache; do not disrupt it.
- IntegrityError: discard invalid data and refuse; no automatic retry/fallback.
- DownloadError: other failure; retain valid partial data when possible.

Resume requires a strong ETag, Range and If-Range, exact 206 Content-Range,
unchanged effective resource identity and matching ETag. A 200 reply to a
range request or a changed validator does not overwrite partial bytes.
Different providers or changing canonical source URLs use separate caches.
A server without strong validators can complete a fresh transfer but
cannot safely resume an interrupted partial. No cross-mirror resumption.

At most four connection/transfer attempts per invocation (including the
first), with a fixed two-second interruptible reconnect delay. Selected
transient HTTP statuses and interrupted transfers are retried; protocol,
size, content-type, and digest errors are not. The 30-second socket timeout
is a blocking-I/O timeout, not a hard wall-clock inactivity watchdog.
There is no overall elapsed-transfer deadline. DNS, TLS, header parsing,
slow-trickle network I/O and local disk calls can delay cancellation;
no blocked-I/O heartbeat or strict latency guarantee yet. No Retry-After
processing or configurable retry policy in this first increment.

Progress snapshots use existing phase/byte/elapsed/speed terminology,
plus attempt (one-based where applicable). Phases: preparing, connecting,
downloading, retry_wait, verifying, completed, paused, cancelled, failed.
Resumed speed excludes previously cached bytes. Completed means verified
archive only, never installed dependency. The returned cache path still
belongs to the cache; the eventual installer must copy and independently
rehash in private staging and coordinate cache consumption/cleanup.
No automatic startup, UI controls, command line or repair integration yet.
An ordinary recorder shutdown must eventually request pause, not cancel.

## Testing

```powershell
python -m unittest discover -s tests -p "test_dependency_download.py" -v
python -m unittest discover -s tests -p "test_ffmpeg_archive*.py" -v
python -m unittest discover -s tests -p "test_lanzou_resolver.py" -v
```

Offline tests mock the transport; real Windows locking, live HTTPS
redirects, pause/resume, and abrupt process termination need separate
verification. Existing FFmpeg archive installer is unchanged and still
uses its earlier transfer budget until deliberately integrated.
