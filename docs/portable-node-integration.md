# Portable Node: production binding (intermediate Alpha1 development)

Windows imports of src no longer modify PATH or invoke the legacy Node
initializer. The old Windows download function is disabled. Before starting
room workers, main validates only node/node.exe relative to the recorder
root and binds one NodeExecutor and one private LocalExecJS runtime.
Missing/invalid runtime stops startup; no system fallback or overwrite.
Automatic pinned installation, persistent incomplete-install detection,
authorized repair and early startup control are still pending.

Six compile calls (Douyu twice, LiveMe, Haixiu, Taobao and Douyin X-Bogus)
and the Migu direct script call use recorder_js. Migu uses an async worker
thread for its bounded direct execution. Legacy non-Windows runtime
selection is retained for future porting; main.py rejects non-Windows
startup before dependency initialization. Existing remote JavaScript (Douyu) is not sandboxed;
process ownership and output/time limits do not establish trust in code.

The main shutdown event is visible to the Node executor immediately;
admission closes, owned native calls check cancellation and the main
thread waits for drain before reporting runtime_stopped. Intentional
cancellation at the worker boundary is not treated as a room failure.
Room-specific cancellation, full startup/stop integration and actual
Windows representative-script and frozen-package tests remain outstanding.
