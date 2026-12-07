"""桌面客户端入口：解析命令行参数、初始化 QApplication 并启动主窗口。"""
from __future__ import annotations

import argparse
import signal
import sys
from pathlib import Path

from ..service import ScanOptions


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Shadow Agent Detector 桌面客户端")
    parser.add_argument("--load", metavar="FILE", help="启动时载入导出的扫描 JSON（演示模式，不立即扫描）")
    parser.add_argument("--policy", metavar="FILE", help="启动时加载授权策略 JSON")
    parser.add_argument("--no-system", action="store_true", help="跳过系统级采集源，仅扫描用户目录")
    parser.add_argument("--no-agent-config", action="store_true", help="默认关闭 Agent 配置采集")
    parser.add_argument("--no-auto-scan", action="store_true", help="启动时不自动执行首次扫描")
    parser.add_argument("--home", action="append", help="指定要盘点的用户目录，可重复")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        from PySide6.QtCore import QTimer
        from PySide6.QtWidgets import QApplication
    except ImportError as exc:
        print("缺少 PySide6，请先安装桌面依赖：pip install -e '.[desktop]' 或 uv sync --extra desktop",
              file=sys.stderr)
        raise SystemExit(1) from exc

    from .main_window import MainWindow

    options = ScanOptions(
        include_agent_config=not args.no_agent_config,
        include_system=not args.no_system,
        policy_path=args.policy,
        homes=[Path(item).expanduser().absolute() for item in args.home] if args.home else None,
    )

    app = QApplication(sys.argv[:1])
    app.setApplicationName("Shadow Agent Detector")
    app.setQuitOnLastWindowClosed(True)

    window = MainWindow(options)
    app.aboutToQuit.connect(window.cleanup)

    # 终端按 Ctrl+C 或收到 SIGTERM 时走正常退出流程，避免卡死在 Qt 事件循环中
    def _handle_signal(*_) -> None:
        QTimer.singleShot(0, window.quit_app)

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)
    # 定时让出一点时间给 Python 解释器处理待决的 POSIX 信号
    sig_timer = QTimer(app)
    sig_timer.start(200)
    sig_timer.timeout.connect(lambda: None)

    window.show()

    if args.load:
        window.load_file(args.load)
    elif not args.no_auto_scan:
        # 延迟到事件循环启动后再触发首次扫描，让窗口先渲染出来
        QTimer.singleShot(100, window.start_scan)

    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
