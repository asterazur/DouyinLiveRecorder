# Douyin quality selection — Alpha1 work in progress

## Evidence (2026-12-02)

At recorder revision 49d4aa69, two public live rooms (portrait and 4:3 landscape)
were inspected using the existing web retrieval function and FFprobe 9.1.
All 13 HLS URLs rejected HEAD with HTTP 405 but opened in FFprobe. All 15 FLV
URLs returned HEAD 200; two were audio-only. All 26 video candidates were
probed successfully. The legacy selection replay downgraded OD to FULL_HD1,
UHD to HD1, HD to SD1, SD to SD2, LD to SD1 in both rooms. In these rooms
FULL_HD1 was 1080p, so the exact reported OD-to-720p symptom was not reproduced.
See upstream issue https://github.com/ihmily/DouyinLiveRecorder/issues/1481.

SDK data exposed origin, hd, sd, ld, md and ao; one room also had uhd.
Observed short-side resolutions: origin 1080, uhd 1080, hd/sd 720, ld 540,
md 360. Landscape origin lacked advertised dimensions. FULL_HD1 was an
alias of origin in one room, uhd in the other. These are observations,
not universal guarantees. No room identifiers, cookies or signed URLs
are included.

## Agreed scope

Original is a designation, not a fixed resolution; explicitly requesting
Original prefers it first. Otherwise place it by actual/advertised
resolution, preferring it at equal resolution. Numerical targets use
short-side pixels (portrait/landscape), provisionally UHD=1080, HD=720,
SD=540, LD=360 for Douyin; other platforms are unchanged.

Fallback policy: up_then_down (default), down_then_up, down_only.
Try nearest same/directional resolution first; both usable transports at
a tier before moving to another tier. No automatic audio-only video
substitution; keep intentional audio recording behaviour. Unknown
dimensions require bounded verification before numerical selection.
Original without known dimensions can be attempted first if requested;
if absent/unresolvable there is no numerical original ceiling, and known
alternatives are ordered highest first. Never infer resolution from labels.

## This commit

Standalone inventory and ordering, with synthetic fixtures reflecting the
two observed response shapes. No production call site changed. No HEAD
request performed by this module. The unresolved list is a requirement for
the future caller to resolve, not an instruction to blindly record unknown
quality. Actual video recordability is not established by this module.
SDK group selection uses first usable pull group, else core; map-only
fallback remains available and does not invent dimensions.

## Remaining integration

Use bounded owned local FFprobe for unknown and selected stream
verification, with cancellation and transport-aware fallback. Replan on
observed metadata mismatch before starting recording; never exceed a
numerical ceiling in down_only mode. Avoid multiple redundant probes;
actual long-running recording can still fail after a successful probe.
Keep the legacy non-Douyin paths unchanged. Wire the three policy values
into recorder config and GUI, default on missing setting. Report verified
actual quality and reason in one translated recording-started Status
entry. Validate real recording and GUI integration before publication.

Deferred: separate Highest quality mode, adaptive disk-space-driven
quality changes, comprehensive cross-platform resolution ranking. During
portable FFmpeg integration, apply a conservative minimum 50% conversion
space allowance (additional allowance for re-encoding where required),
preserve free-space reserve, coordinate competing conversions, preserve
originals and emit skipped/aborted status. No conversion changes here.

## Stage B: bounded stream inspection

The standalone douyin_probe module uses the existing owned native process
runner with an explicit previously validated FFprobe path, a 15-second
default wall timeout, bounded output, cancellation and safe metadata.
Each result describes one transport candidate; metadata of one transport
must not be treated as proof for another. Audio-only, missing dimensions,
ambiguous video and failed probes are distinguished. The average frame rate
is reported only if available, not inferred from r_frame_rate.

This commit adds offline mocked invocation/parser tests, not production
integration or live-stream tests. An approved runtime remains a caller
precondition; full runtime validation and retirement of the Lanzou route
belong to portable FFmpeg integration. HTTP(S) stream URLs only; explicit
HTTP proxy support, no implicit SOCKS conversion. No raw diagnostics or
signed URLs returned. No fallback on deliberate cancellation.

## Stage C1: transport-aware selection orchestration

The standalone douyin_select module combines inventory ordering with an
injected bounded probe. FLV/HLS are inspected separately, FLV preferred
within a variant unless HEVC is advertised or detected. Unknown dimensions
are resolved before numerical selection; verified discrepancies replan the
remaining candidates. A selected URL has its own verified metadata. No
HEAD, no blind downgrade, no audio-only substitution, no URL rewriting.
Cancellation propagates. Default search limits: 16 probes, 90 seconds,
15 seconds per probe (or remaining budget). These are initial conservative
bounds; a verified policy-compatible alternative may be used if the budget
expires. They are not a guarantee of probing every possible stream.

This is not yet a production call-site change. Next integrate the runtime
and existing record/disable/shutdown paths, including proxy/HTTPS and format
compatibility, event fields, and real recording verification. Preserve
intentional audio recording behaviour and all non-Douyin paths.

## Stage C2: Windows recorder wiring

The Windows Douyin video path now requests raw room data and retains live
status independently of candidate selection. Selection occurs only after
the push-only/disabled-room checks. The local FFprobe path is explicit;
missing/unsuitable probe runtime produces no recording candidate and
normal monitoring continues. The production startup installer and full
mandatory-runtime validation still need replacement in the dependency
integration stage. Intentional audio output and non-Windows/other platform
selection paths retain their legacy behavior.

Configuration key [录制设置] 抖音画质回退策略 accepts up_then_down (default),
down_then_up and down_only. An invalid or missing value defaults to
up_then_down. GUI editing and localized labels remain pending.
Probe and recorder share the existing recording user agent and normalized
HTTP proxy. Forced HTTPS, if enabled, is applied before probing rather
than rewriting the verified URL afterward. No HEAD check in this Windows
video path. Existing HEVC-to-TS policy is retained based on observed codec.
Cancellation observes shutdown, disk-space stop and room disable.

The existing recording_started event receives optional quality_requested,
quality_actual_resolution, quality_actual_width, quality_actual_height,
quality_actual_fps, quality_actual_codec, quality_actual_bitrate,
quality_transport, quality_fallback_reason and quality_verification fields.
The verification marker ffprobe_preflight denotes inspection of the selected
input before FFmpeg starts, not validation of recorded output. Unknown
values remain null. These additive fields do not change the existing
recording_started event timing. No stream URLs or proxy credentials added
to these fields. GUI status rendering remains pending.

The new adapter/wiring tests are offline; actual runtime invocation,
frozen packaging, live capture, startup validation, and UI tests remain
required. Do not publish this intermediate revision as Alpha1.

## Stage C3: isolated Windows live smoke, 2026-12-02

Actual production web retrieval (extracted function), quality adapter and
owned FFprobe preflight succeeded on Windows with the pinned Gyan FFmpeg
9.1 distribution. Initial recording attempts failed immediately with
invalid argument (-22); the input-side -thread_queue_size option was
removed upstream in FFmpeg commit 8d8c3fd8 (2026-09-21). Removing only
that option from the shared recording command in the isolated harness
resolved the failure. Production now omits it; the separate output
-max_muxing_queue_size remains unchanged.

Two 12-second stream-copy TS captures passed with this correction.
Original and UHD (1080 short-side target) both selected origin via FLV
in one probe each (0.266 s and 0.188 s). Verified input and output:
1088x1920, H.264, 22 fps; each output contained one audio stream and
264 video packets. Durations 12.034444 and 12.044444 seconds, sizes
5177520 and 5175640 bytes, both FFmpeg exit codes zero and no stderr.
UHD was reported as higher_quality under the default up_then_down
policy: exact short-side target comparison is intentional for now.
Total isolated smoke elapsed 26.047 s, exit zero; clean checkout.
Earlier pre-cancelled selection also passed.

This verifies actual adapter/native preflight and short TS capture with
the corrected argument list, not the full main lifecycle, event emission,
active cancellation, sustained recording, other formats/platforms or
frozen packaging. Full startup/runtime integration and release gates
remain outstanding. No private room URLs, paths or signatures recorded here.
