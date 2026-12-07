"""主窗口：侧边栏导航 + 7 个页面 + 工具栏 + 托盘。"""
from __future__ import annotations

import platform
import subprocess
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QModelIndex, Qt, QTimer, QUrl
from PySide6.QtGui import QAction, QDesktopServices
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QFileDialog, QFrame, QGridLayout, QHBoxLayout,
    QHeaderView, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow, QMenu, QMessageBox, QPushButton,
    QSpinBox, QSplitter, QStackedWidget, QSystemTrayIcon, QTableView, QTextBrowser, QToolBar, QVBoxLayout, QWidget,
)

from .. import __version__
from ..service import RISKY_AUTHORIZATIONS, ScanOptions, ScanTracker, load_result, save_result, summarize
from . import theme
from .table_models import (
    AGENT_COLUMNS, ASSET_COLUMNS, COVERAGE_COLUMNS, EVENT_COLUMNS, RECORD_ROLE, REVIEW_COLUMNS, SORT_ROLE,
    AssetFilterProxy, RecordTableModel,
)
from .widgets import DistributionBars, StatCard, agent_html, asset_html, make_icon, review_html
from .worker import ScanWorker

PAGES = ["总览", "资产", "运行中", "待审", "采集覆盖", "事件", "网络（预留）"]


def _page_title(text: str, subtitle: str = "") -> QWidget:
    box = QWidget()
    layout = QVBoxLayout(box)
    layout.setContentsMargins(0, 0, 0, 4)
    title = QLabel(text)
    title.setObjectName("pageTitle")
    layout.addWidget(title)
    if subtitle:
        hint = QLabel(subtitle)
        hint.setObjectName("muted")
        hint.setWordWrap(True)
        layout.addWidget(hint)
    return box


def _table(model, proxy=None) -> QTableView:
    view = QTableView()
    if proxy is None:
        from PySide6.QtCore import QSortFilterProxyModel
        proxy = QSortFilterProxyModel(view)
        proxy.setSortRole(SORT_ROLE)
    proxy.setSourceModel(model)
    view.setModel(proxy)
    view.setSortingEnabled(True)
    view.setAlternatingRowColors(True)
    view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    view.verticalHeader().setVisible(False)
    view.setShowGrid(False)
    view.setWordWrap(False)
    header = view.horizontalHeader()
    header.setStretchLastSection(True)
    for index, column in enumerate(model.columns):
        if column.width:
            view.setColumnWidth(index, column.width)
    header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    return view


class MainWindow(QMainWindow):
    def __init__(self, options: ScanOptions | None = None, *, notifications: bool = True):
        super().__init__()
        self.options = options or ScanOptions()
        self.notifications = notifications
        self.tracker = ScanTracker()
        self.result: dict | None = None
        self.events: list[dict] = []
        self.worker: ScanWorker | None = None
        self.minimize_to_tray = False
        self._closing = False
        self._tray_menu: QMenu | None = None

        self.setWindowTitle(f"Shadow Agent Detector {__version__}")
        self.setWindowIcon(make_icon())
        self.resize(1280, 800)
        self.setStyleSheet(theme.STYLESHEET)

        self.asset_model = RecordTableModel(ASSET_COLUMNS, self)
        self.agent_model = RecordTableModel(AGENT_COLUMNS, self)
        self.review_model = RecordTableModel(REVIEW_COLUMNS, self)
        self.coverage_model = RecordTableModel(COVERAGE_COLUMNS, self)
        self.event_model = RecordTableModel(EVENT_COLUMNS, self)
        self.attention_model = RecordTableModel(ASSET_COLUMNS[:5], self)
        self.recent_model = RecordTableModel(EVENT_COLUMNS, self)
        self.asset_proxy = AssetFilterProxy(self)

        self._build_toolbar()
        self._build_menu()
        self._build_body()
        self._build_status()
        self._build_tray()

        self.auto_timer = QTimer(self)
        self.auto_timer.timeout.connect(self.start_scan)

    # ---------- 构建界面 ----------

    def _build_toolbar(self) -> None:
        bar = QToolBar("扫描")
        bar.setMovable(False)
        self.addToolBar(bar)
        title = QLabel("  🛡  Shadow Agent Detector  ")
        title.setObjectName("title")
        bar.addWidget(title)
        spacer = QWidget()
        spacer.setSizePolicy(spacer.sizePolicy().horizontalPolicy().Expanding,
                             spacer.sizePolicy().verticalPolicy().Preferred)
        bar.addWidget(spacer)
        self.scan_button = QPushButton("▶  立即扫描")
        self.scan_button.setObjectName("primary")
        self.scan_button.clicked.connect(self.start_scan)
        bar.addWidget(self.scan_button)
        self.auto_check = QCheckBox("自动扫描")
        self.auto_check.toggled.connect(self._toggle_auto)
        bar.addWidget(self.auto_check)
        self.interval_spin = QSpinBox()
        self.interval_spin.setRange(10, 3600)
        self.interval_spin.setValue(60)
        self.interval_spin.setSuffix(" 秒")
        self.interval_spin.valueChanged.connect(lambda _: self._toggle_auto(self.auto_check.isChecked()))
        bar.addWidget(self.interval_spin)
        self.config_check = QCheckBox("Agent 配置")
        self.config_check.setChecked(self.options.include_agent_config)
        self.config_check.setToolTip("读取 MCP 声明、模型地址和密钥变量名（不读取密钥值）")
        self.config_check.toggled.connect(lambda value: setattr(self.options, "include_agent_config", value))
        bar.addWidget(self.config_check)
        self.policy_button = QPushButton("策略…")
        self.policy_button.clicked.connect(self.choose_policy)
        bar.addWidget(self.policy_button)

    def _build_menu(self) -> None:
        menu = self.menuBar()
        file_menu = menu.addMenu("文件")
        for text, slot, shortcut in [("导入扫描 JSON…", self.import_result, "Ctrl+O"),
                                     ("导出扫描 JSON…", self.export_result, "Ctrl+S"),
                                     ("加载授权策略…", self.choose_policy, None),
                                     ("清除授权策略", self.clear_policy, None)]:
            action = file_menu.addAction(text, slot)
            if shortcut:
                action.setShortcut(shortcut)
        file_menu.addSeparator()
        file_menu.addAction("退出", self.quit_app).setShortcut("Ctrl+Q")
        scan_menu = menu.addMenu("扫描")
        scan_menu.addAction("立即扫描", self.start_scan).setShortcut("Ctrl+R")
        system_action = QAction("包含系统来源", self, checkable=True, checked=self.options.include_system)
        system_action.toggled.connect(lambda value: setattr(self.options, "include_system", value))
        scan_menu.addAction(system_action)
        tray_action = QAction("关闭窗口时最小化到托盘", self, checkable=True, checked=self.minimize_to_tray)
        tray_action.toggled.connect(lambda value: setattr(self, "minimize_to_tray", value))
        scan_menu.addAction(tray_action)
        scan_menu.addAction("清空事件时间线", self.clear_events)
        help_menu = menu.addMenu("帮助")
        help_menu.addAction("关于", self.show_about)

    def _build_body(self) -> None:
        root = QWidget()
        root.setObjectName("root")
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self.sidebar = QListWidget()
        self.sidebar.setObjectName("sidebar")
        self.sidebar.setFixedWidth(170)
        for name in PAGES:
            item = QListWidgetItem(name)
            if name.startswith("网络"):
                item.setToolTip("网络观察界面将在后续版本提供")
            self.sidebar.addItem(item)
        self.stack = QStackedWidget()
        for builder in (self._overview_page, self._assets_page, self._agents_page, self._review_page,
                        self._coverage_page, self._events_page, self._network_page):
            page = builder()
            page.setContentsMargins(20, 16, 20, 16)
            self.stack.addWidget(page)
        self.sidebar.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.sidebar.setCurrentRow(0)
        layout.addWidget(self.sidebar)
        layout.addWidget(self.stack, 1)
        self.setCentralWidget(root)

    def _overview_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(_page_title("总览", "本机 AI 软件安装、运行与授权情况"))
        cards = QGridLayout()
        cards.setSpacing(12)
        self.cards = {
            "assets": StatCard("AI 资产", theme.ACCENT),
            "installed": StatCard("确认安装", "#7c8cff"),
            "running": StatCard("运行中", "#34c37a"),
            "risky": StatCard("未批准 / 禁止", theme.AUTH_COLORS["unsanctioned"]),
            "review": StatCard("待审候选", theme.MUTED),
        }
        for column, card in enumerate(self.cards.values()):
            cards.addWidget(card, 0, column)
        layout.addLayout(cards)

        charts = QHBoxLayout()
        charts.setSpacing(12)
        self.type_bars, self.auth_bars = DistributionBars(), DistributionBars()
        for title, bars in (("按类型", self.type_bars), ("按授权", self.auth_bars)):
            panel = QFrame()
            panel.setObjectName("panel")
            box = QVBoxLayout(panel)
            label = QLabel(title)
            label.setObjectName("cardTitle")
            box.addWidget(label)
            box.addWidget(bars)
            charts.addWidget(panel, 1)
        layout.addLayout(charts)

        lists = QHBoxLayout()
        lists.setSpacing(12)
        for title, model, attr in (("⚠ 需要关注：未批准或禁止且正在运行", self.attention_model, "attention_view"),
                                   ("最近事件", self.recent_model, "recent_view")):
            panel = QFrame()
            panel.setObjectName("panel")
            box = QVBoxLayout(panel)
            label = QLabel(title)
            label.setObjectName("cardTitle")
            box.addWidget(label)
            view = _table(model)
            setattr(self, attr, view)
            box.addWidget(view)
            lists.addWidget(panel, 1)
        self.attention_view.doubleClicked.connect(lambda index: self._jump_to_asset(index))
        # 总览子表空间较窄，收紧列宽减少横向滚动
        for col, width in enumerate((130, 72, 100, 64, 72)):
            self.attention_view.setColumnWidth(col, width)
        for col, width in enumerate((72, 84, 130, 64)):
            self.recent_view.setColumnWidth(col, width)
        layout.addLayout(lists, 1)
        return page

    def _assets_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(_page_title("资产", "安装盘点与运行关联后的资产清单；双击在文件管理器中显示"))
        filters = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("搜索产品、路径、用户、版本…")
        self.search.textChanged.connect(lambda text: self.asset_proxy.set_filters(text=text))
        filters.addWidget(self.search, 2)
        self.type_filter = self._combo([("全部类型", "")] + [(v, k) for k, v in theme.TYPES.items()],
                                       lambda value: self.asset_proxy.set_filters(asset_type=value))
        self.auth_filter = self._combo([("全部授权", "")] + [(v, k) for k, v in theme.AUTH.items()],
                                       lambda value: self.asset_proxy.set_filters(authorization=value))
        self.run_filter = self._combo([("全部运行状态", ""), ("运行中", "running"), ("未运行", "not_running"),
                                       ("未知", "unknown")], lambda value: self.asset_proxy.set_filters(running=value))
        for combo in (self.type_filter, self.auth_filter, self.run_filter):
            filters.addWidget(combo, 1)
        self.asset_count = QLabel("")
        self.asset_count.setObjectName("muted")
        filters.addWidget(self.asset_count)
        layout.addLayout(filters)
        self.asset_view = _table(self.asset_model, self.asset_proxy)
        self.asset_detail = QTextBrowser()
        self.asset_detail.setHtml(asset_html(None))
        self.asset_view.selectionModel().currentRowChanged.connect(
            lambda current, _: self.asset_detail.setHtml(asset_html(current.data(RECORD_ROLE))))
        self.asset_view.doubleClicked.connect(self._reveal_asset)
        self.asset_proxy.rowsInserted.connect(self._update_asset_count)
        self.asset_proxy.rowsRemoved.connect(self._update_asset_count)
        self.asset_proxy.modelReset.connect(self._update_asset_count)
        self.asset_proxy.layoutChanged.connect(self._update_asset_count)
        layout.addWidget(self._split(self.asset_view, self.asset_detail), 1)
        return page

    def _agents_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(_page_title("运行中", "按进程身份识别到的运行中 Agent；同一产品的多个进程按进程树合并"))
        self.agent_view = _table(self.agent_model)
        self.agent_detail = QTextBrowser()
        self.agent_detail.setHtml(agent_html(None))
        self.agent_view.selectionModel().currentRowChanged.connect(
            lambda current, _: self.agent_detail.setHtml(agent_html(current.data(RECORD_ROLE))))
        layout.addWidget(self._split(self.agent_view, self.agent_detail), 1)
        return page

    def _review_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(_page_title("待审", "身份尚未确认的候选对象：只有名称相似、仅有状态目录、未知 AI 插件或孤立配置"))
        self.review_view = _table(self.review_model)
        self.review_detail = QTextBrowser()
        self.review_detail.setHtml(review_html(None))
        self.review_view.selectionModel().currentRowChanged.connect(
            lambda current, _: self.review_detail.setHtml(review_html(current.data(RECORD_ROLE))))
        layout.addWidget(self._split(self.review_view, self.review_detail), 1)
        return page

    def _coverage_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(_page_title("采集覆盖", "每个采集来源是否完整读取；不完整时保留上一轮结果并标记为旧记录"))
        self.coverage_summary = QLabel("")
        layout.addWidget(self.coverage_summary)
        self.coverage_view = _table(self.coverage_model)
        layout.addWidget(self.coverage_view, 1)
        return page

    def _events_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(_page_title("事件", "本次启动以来，相邻两次扫描之间的变化"))
        self.event_view = _table(self.event_model)
        self.event_view.sortByColumn(0, Qt.SortOrder.DescendingOrder)
        layout.addWidget(self.event_view, 1)
        return page

    def _network_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(_page_title("网络观察（预留）"))
        hint = QLabel("网络观察将在后续版本提供：本机模型端口监听、连接本机模型服务、连接模型服务商 IP。\n"
                      "当前可在命令行使用 shadow-agent-detector --once --network 查看。")
        hint.setObjectName("muted")
        hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(hint, 1)
        return page

    def _build_status(self) -> None:
        self.status_label = QLabel("尚未扫描")
        self.policy_label = QLabel("")
        self.statusBar().addWidget(self.status_label, 1)
        self.statusBar().addPermanentWidget(self.policy_label)
        self._update_policy_label()

    def _build_tray(self) -> None:
        self.tray = None
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        self.tray = QSystemTrayIcon(make_icon(), self)
        self.tray.setToolTip("Shadow Agent Detector")
        # 必须持有菜单引用，避免局部变量被 GC 回收导致托盘菜单失效或退出异常
        self._tray_menu = QMenu(self)
        self._tray_menu.addAction("显示主窗口", self._show_window)
        self._tray_menu.addAction("立即扫描", self.start_scan)
        self._tray_menu.addSeparator()
        self._tray_menu.addAction("退出", self.quit_app)
        self.tray.setContextMenu(self._tray_menu)
        self.tray.activated.connect(lambda reason: self._show_window()
                                    if reason == QSystemTrayIcon.ActivationReason.Trigger else None)
        self.tray.show()

    # ---------- 辅助 ----------

    @staticmethod
    def _combo(items: list[tuple[str, str]], on_change) -> QComboBox:
        combo = QComboBox()
        for text, value in items:
            combo.addItem(text, value)
        combo.currentIndexChanged.connect(lambda _: on_change(combo.currentData()))
        return combo

    @staticmethod
    def _split(table: QTableView, detail: QTextBrowser) -> QSplitter:
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(table)
        splitter.addWidget(detail)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        return splitter

    def _update_asset_count(self, *_) -> None:
        self.asset_count.setText(f"{self.asset_proxy.rowCount()} / {self.asset_model.rowCount()} 项")

    def _update_policy_label(self) -> None:
        path = self.options.policy_path
        self.policy_label.setText(f"策略：{Path(path).name if path else '默认白名单'}  ")

    def _show_window(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _jump_to_asset(self, index: QModelIndex) -> None:
        asset = index.data(RECORD_ROLE)
        self.sidebar.setCurrentRow(1)
        self.search.setText(asset.get("product_name", ""))

    def _reveal_asset(self, index: QModelIndex) -> None:
        path = Path((index.data(RECORD_ROLE) or {}).get("install_path") or "")
        if not path.is_absolute() or not path.exists():
            self.status_label.setText(f"路径不存在或不是本地路径：{path}")
            return
        if platform.system() == "Darwin":
            # 使用 -R 只在 Finder 中定位，不会启动 .app
            subprocess.Popen(["open", "-R", str(path)])
        else:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(path if path.is_dir() else path.parent)))

    # ---------- 扫描 ----------

    def start_scan(self) -> None:
        if self._closing or (self.worker is not None and self.worker.isRunning()):
            return
        self.scan_button.setEnabled(False)
        self.scan_button.setText("扫描中…")
        self.status_label.setText("正在扫描安装记录与运行进程…")
        self.worker = ScanWorker(ScanOptions(**vars(self.options)), self)
        self.worker.finished_ok.connect(self._scan_finished)
        self.worker.failed.connect(self._scan_failed)
        self.worker.finished.connect(self._scan_done)
        self.worker.start()

    def _scan_done(self) -> None:
        if self._closing:
            return
        self.scan_button.setEnabled(True)
        self.scan_button.setText("▶  立即扫描")

    def _scan_failed(self, message: str) -> None:
        if self._closing:
            return
        self.status_label.setText(f"扫描失败：{message}")
        if self.isVisible():
            QMessageBox.warning(self, "扫描失败", message)

    def _scan_finished(self, result: dict) -> None:
        if self._closing:
            return
        first = not self.tracker.initialized
        events = self.tracker.update(result)
        self.apply_result(result, events)
        self._notify(events, first)

    def _toggle_auto(self, enabled: bool) -> None:
        self.auto_timer.stop()
        if enabled:
            self.auto_timer.start(self.interval_spin.value() * 1000)

    def _notify(self, events: list[dict], first: bool) -> None:
        if not (self.notifications and self.tray):
            return
        risky = [e for e in events if e["event_type"] == "asset_discovered"
                 and e.get("authorization") in RISKY_AUTHORIZATIONS]
        if not risky:
            return
        if first:
            self.tray.showMessage("Shadow Agent Detector", f"本机发现 {len(risky)} 项未批准或禁止的 AI 资产",
                                  QSystemTrayIcon.MessageIcon.Warning, 5000)
        else:
            names = "、".join(sorted({e.get("product_name") or "" for e in risky}))
            self.tray.showMessage("发现新的未授权 AI 软件", names, QSystemTrayIcon.MessageIcon.Warning, 5000)

    # ---------- 渲染结果 ----------

    def apply_result(self, result: dict, events: list[dict] | None = None) -> None:
        self.result = result
        inventory = result.get("inventory") or {}
        summary = summarize(result)
        self.events = (events or []) + self.events
        self.events = self.events[:2000]

        self.asset_model.set_records(inventory.get("assets", []))
        self.agent_model.set_records(result.get("agents", []))
        self.review_model.set_records(inventory.get("review_queue", []))
        self.coverage_model.set_records(sorted(
            ({"source": key, **value} for key, value in inventory.get("coverage", {}).items()),
            key=lambda item: (item.get("status") == "ok", item["source"])))
        self.event_model.set_records(self.events)
        self.attention_model.set_records(summary["attention"])
        self.recent_model.set_records(self.events[:10])
        self.asset_detail.setHtml(asset_html(None))

        self.cards["assets"].set_value(summary["assets"], f"{summary['agents']} 个运行中 Agent")
        self.cards["installed"].set_value(summary["installed"], "有安装证据")
        self.cards["running"].set_value(summary["running"], "可关联到进程")
        self.cards["risky"].set_value(summary["risky"], f"其中运行中 {len(summary['attention'])} 项")
        self.cards["review"].set_value(summary["review"], "身份待确认")
        self.type_bars.set_rows([(theme.type_label(k), v, theme.TYPE_COLORS.get(k, theme.ACCENT))
                                 for k, v in summary["by_type"].items()])
        self.auth_bars.set_rows([(theme.auth_label(k), summary["by_authorization"][k], theme.AUTH_COLORS[k])
                                 for k in ("forbidden", "unsanctioned", "unknown", "approved")
                                 if k in summary["by_authorization"]])
        partial = summary["coverage_partial"]
        self.coverage_summary.setText(
            f"共 {summary['coverage_total']} 个采集来源，" +
            (f"<span style='color:{theme.AUTH_COLORS['unsanctioned']}'>{partial} 个不完整</span>" if partial
             else f"<span style='color:{theme.AUTH_COLORS['approved']}'>全部完整</span>"))
        self.sidebar.item(3).setText(f"待审  ({summary['review']})" if summary["review"] else "待审")
        self.sidebar.item(2).setText(f"运行中  ({summary['agents']})" if summary["agents"] else "运行中")

        when = result.get("scanned_at")
        try:
            when = datetime.fromisoformat(when).astimezone().strftime("%Y-%m-%d %H:%M:%S") if when else "—"
        except ValueError:
            pass
        seconds = result.get("scan_seconds", inventory.get("duration_seconds"))
        runtime = "进程采集正常" if result.get("reliable", True) else "进程采集不可用，运行状态未知"
        self.status_label.setText(f"上次扫描 {when}" + (f" · 耗时 {seconds:.2f}s" if seconds else "") +
                                  f" · {runtime} · 新事件 {len(events or [])} 条")

    # ---------- 菜单动作 ----------

    def import_result(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "导入扫描结果", "", "JSON (*.json)")
        if path:
            self.load_file(path)

    def load_file(self, path: str) -> None:
        try:
            result = load_result(path)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "导入失败", str(exc))
            return
        self.tracker.reset()
        events = self.tracker.update(result)
        events.insert(0, {"event_type": "scan_imported", "observed_at": result.get("scanned_at"),
                          "product_name": Path(path).name, "authorization": "unknown",
                          "detail": f"{len((result.get('inventory') or {}).get('assets', []))} 项资产"})
        self.apply_result(result, events)

    def export_result(self) -> None:
        if not self.result:
            QMessageBox.information(self, "导出", "还没有扫描结果")
            return
        default = f"shadow-agent-scan-{datetime.now():%Y%m%d-%H%M%S}.json"
        path, _ = QFileDialog.getSaveFileName(self, "导出扫描结果", default, "JSON (*.json)")
        if path:
            save_result(self.result, path)
            self.status_label.setText(f"已导出 {path}")

    def choose_policy(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "选择授权策略", "", "JSON (*.json)")
        if not path:
            return
        from ..policy import Policy
        try:
            Policy.load(path)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "策略无效", str(exc))
            return
        self.options.policy_path = path
        self._update_policy_label()
        self.start_scan()

    def clear_policy(self) -> None:
        self.options.policy_path = None
        self._update_policy_label()
        self.start_scan()

    def clear_events(self) -> None:
        self.events = []
        self.event_model.set_records([])
        self.recent_model.set_records([])

    def show_about(self) -> None:
        QMessageBox.about(self, "关于", f"<b>Shadow Agent Detector {__version__}</b><br>"
                          "员工终端 AI 软件安装盘点、运行检测与授权分类工具。<br>"
                          "只读取安装元数据与进程身份，不采集聊天内容、Prompt 或密钥值。")

    def cleanup(self) -> None:
        """幂等清理定时器、后台线程和系统托盘，确保各类退出路径都能干净结束。"""
        if self._closing:
            return
        self._closing = True
        self.auto_timer.stop()
        if self.worker is not None:
            self.worker.cancel()
            # 最多短暂等待当前扫描收尾；守护线程不会阻塞进程退出或触发 Qt 销毁崩溃
            self.worker.wait(500)
        if self.tray is not None:
            self.tray.hide()
            self.tray.setContextMenu(None)

    def quit_app(self) -> None:
        self.minimize_to_tray = False
        self.cleanup()
        self.close()
        app = QApplication.instance()
        if app is not None:
            app.quit()

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt API
        if self.minimize_to_tray and self.tray and not self._closing:
            self.hide()
            event.ignore()
            return
        self.cleanup()
        event.accept()
