# Portable FFmpeg/FFprobe: Windows validation and startup

Stage D2a-D2b replaces legacy Windows FFmpeg discovery/installation with
explicit local-pair validation. Both ffmpeg/ffmpeg.exe and ffprobe.exe
are mandatory. Existing manual builds may pass compatibility validation:
plain local AMD64 executables, matching version tokens, libx264, AAC and
libmp3lame encoders, and an in-memory H.264/AAC MPEG-TS encode/probe test.
No fixed release floor is imposed on manually supplied builds. This is
not proof of publisher authenticity, complete codec/protocol support,
or compatibility with every recording format. FFplay is optional at runtime.

The validation uses bounded owned subprocesses, cancellation, a minimal
child environment and no network or disk media fixture. Production
recording, conversion and Douyin preflight receive the validated absolute
paths. The old Windows Lanzou download and unsafe extraction path is
removed from ffmpeg_install.py. Legacy Linux/macOS paths are retained for
future porting, not supported by this Windows-only recorder entry point.

Missing/invalid dependencies stop startup and are not overwritten.
Pinned installation, durable failed-install state, authorized repair,
early control listener and dependency progress events remain pending.
Full native verification and portable frozen-package tests are required
before release.
