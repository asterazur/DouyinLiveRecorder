"""Private PyExecJS 1.5.1 adapter for the validated local Node executor.

Use runtime.compile/eval/exec_ explicitly. Never register a global runtime
or change PATH/EXECJS_RUNTIME. Keep upstream compilation and result
protocol; replace its unbounded process execution.
"""
import execjs
from execjs import ExternalRuntime
from execjs import _runner_sources

from archive_extract import ArchiveError, ArchiveCancelled
from node_execution import NodeExecutor


class LocalExecJS(ExternalRuntime):
    def __init__(self, executor):
        if not isinstance(executor, NodeExecutor):
            raise TypeError("NodeExecutor required")
        self._executor = executor
        super().__init__(name="Local Node.js (V8)",
                         command=[str(executor.runtime.executable)],
                         runner_source=_runner_sources.Node,
                         encoding="UTF-8", tempfile=False)

    def _binary(self):
        # Called by the upstream constructor; never invoke its _which.
        return [str(self._executor.runtime.executable)]

    class Context(ExternalRuntime.Context):
        def _exec_with_pipe(self, source):
            try:
                return self._runtime._executor.run_source(
                    self._compile(source), cwd=self._cwd)
            except ArchiveCancelled:
                raise
            except ArchiveError:
                # Do not expose subprocess arguments, JS source or output.
                raise execjs.ProgramError("Local Node execution failed") from None

        def _exec_with_tempfile(self, source):
            raise execjs.ProgramError("Temporary-script execution disabled")

        def _extract_result(self, output):
            try:
                return super()._extract_result(output)
            except (ValueError, TypeError, IndexError, execjs.ProgramError):
                raise execjs.ProgramError("Local JavaScript evaluation failed") from None
