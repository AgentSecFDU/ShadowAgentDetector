"""后台扫描工作器：使用守护线程执行扫描，避免阻塞主线程或退出时触发 QThread 销毁崩溃。"""
from __future__ import annotations

import threading

from PySide6.QtCore import QObject, Signal

from ..service import ScanOptions, run_scan


class ScanWorker(QObject):
    finished_ok = Signal(dict)
    failed = Signal(str)
    finished = Signal()

    def __init__(self, options: ScanOptions, parent=None):
        super().__init__(parent)
        self.options = options
        self._cancelled = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self.isRunning():
            return
        self._cancelled.clear()
        self._thread = threading.Thread(target=self._run, name="shadow-desktop-scan", daemon=True)
        self._thread.start()

    def cancel(self) -> None:
        self._cancelled.set()

    def isRunning(self) -> bool:  # noqa: N802 - 保持与 QThread 同名接口
        return self._thread is not None and self._thread.is_alive()

    def wait(self, msecs: int = 1000) -> bool:
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(max(0.0, msecs / 1000.0))
        return not self.isRunning()

    def _run(self) -> None:
        try:
            result = run_scan(self.options)
            if not self._cancelled.is_set():
                self.finished_ok.emit(result)
        except Exception as exc:  # noqa: BLE001 - 任何异常都要回到界面提示，不能静默退出线程
            if not self._cancelled.is_set():
                self.failed.emit(f"{type(exc).__name__}: {exc}")
        finally:
            if not self._cancelled.is_set():
                self.finished.emit()
