"""通用表格模型与资产筛选代理。"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtGui import QColor

from . import theme

RECORD_ROLE = Qt.ItemDataRole.UserRole + 1
SORT_ROLE = Qt.ItemDataRole.UserRole + 2


@dataclass
class Column:
    header: str
    value: Callable[[dict], Any]
    color: Callable[[dict], str | None] | None = None
    sort: Callable[[dict], Any] | None = None
    width: int | None = None


class RecordTableModel(QAbstractTableModel):
    """以 dict 列表为数据源的只读表格；每列由 Column 描述取值、颜色和排序键。"""

    def __init__(self, columns: list[Column], parent=None):
        super().__init__(parent)
        self.columns = columns
        self.records: list[dict] = []

    def set_records(self, records: list[dict]) -> None:
        self.beginResetModel()
        self.records = list(records)
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: N802 - Qt API
        return 0 if parent.isValid() else len(self.records)

    def columnCount(self, parent=QModelIndex()) -> int:  # noqa: N802 - Qt API
        return 0 if parent.isValid() else len(self.columns)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):  # noqa: N802 - Qt API
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.columns[section].header
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        record = self.records[index.row()]
        column = self.columns[index.column()]
        if role == Qt.ItemDataRole.DisplayRole:
            value = column.value(record)
            return "—" if value is None or value == "" else str(value)
        if role == Qt.ItemDataRole.ToolTipRole:
            value = column.value(record)
            return None if value in (None, "") else str(value)
        if role == Qt.ItemDataRole.ForegroundRole and column.color:
            color = column.color(record)
            return QColor(color) if color else None
        if role == RECORD_ROLE:
            return record
        if role == SORT_ROLE:
            key = column.sort(record) if column.sort else column.value(record)
            return "" if key is None else key
        return None


class AssetFilterProxy(QSortFilterProxyModel):
    """资产页的搜索与下拉筛选。"""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.text = ""
        self.asset_type = ""
        self.authorization = ""
        self.running = ""  # "", "running", "not_running", "unknown"
        self.setSortRole(SORT_ROLE)

    def set_filters(self, *, text=None, asset_type=None, authorization=None, running=None) -> None:
        if hasattr(self, "beginFilterChange"):
            self.beginFilterChange()
        if text is not None:
            self.text = text.strip().casefold()
        if asset_type is not None:
            self.asset_type = asset_type
        if authorization is not None:
            self.authorization = authorization
        if running is not None:
            self.running = running
        if hasattr(self, "endFilterChange"):
            self.endFilterChange(QSortFilterProxyModel.Direction.Rows)
        else:
            self.invalidateFilter()

    def filterAcceptsRow(self, row, parent) -> bool:  # noqa: N802 - Qt API
        record = self.sourceModel().records[row]
        if self.asset_type and record.get("asset_type") != self.asset_type:
            return False
        if self.authorization and record.get("authorization") != self.authorization:
            return False
        state = {True: "running", False: "not_running"}.get(record.get("running"), "unknown")
        if self.running and state != self.running:
            return False
        if self.text:
            haystack = " ".join(str(record.get(key) or "") for key in
                                ("product_name", "product_id", "install_path", "owner", "version",
                                 "host_editor", "extension_id")).casefold()
            return self.text in haystack
        return True


def _time(value: str | None) -> str:
    if not value:
        return ""
    try:
        return datetime.fromisoformat(value).astimezone().strftime("%H:%M:%S")
    except ValueError:
        return value


def _owner(asset: dict) -> str:
    return "系统" if asset.get("owner") == "system" else asset.get("owner", "")


ASSET_COLUMNS = [
    Column("产品", lambda a: a.get("product_name"), width=170),
    Column("类型", lambda a: theme.type_label(a.get("asset_type")),
           lambda a: theme.TYPE_COLORS.get(a.get("asset_type")), width=90),
    Column("版本", lambda a: a.get("version"), width=110),
    Column("授权", lambda a: theme.auth_label(a.get("authorization")),
           lambda a: theme.AUTH_COLORS.get(a.get("authorization")), width=70),
    Column("运行", theme.run_label, lambda a: theme.RUN_COLORS.get(a.get("running")),
           sort=lambda a: {True: 0, None: 1, False: 2}.get(a.get("running"), 1), width=90),
    Column("归属", _owner, width=80),
    Column("编辑器", lambda a: a.get("host_editor"), width=80),
    Column("安装位置", lambda a: a.get("install_path")),
]

AGENT_COLUMNS = [
    Column("产品", lambda a: a.get("agent_name"), width=170),
    Column("授权", lambda a: theme.auth_label(a.get("authorization")),
           lambda a: theme.AUTH_COLORS.get(a.get("authorization")), width=70),
    Column("置信度", lambda a: theme.CONFIDENCE.get(a.get("confidence"), a.get("confidence")), width=60),
    Column("进程数", lambda a: len(a.get("pids") or [a.get("pid")]),
           sort=lambda a: len(a.get("pids") or [a.get("pid")]), width=60),
    Column("主 PID", lambda a: a.get("pid"), sort=lambda a: a.get("pid") or 0, width=70),
    Column("环境", lambda a: a.get("platform_context"), width=60),
    Column("可执行文件", lambda a: (a.get("observations") or [{}])[0].get("exe")),
]

REVIEW_COLUMNS = [
    Column("类型", lambda r: theme.REVIEW_KINDS.get(r.get("kind"), r.get("kind")), width=90),
    Column("原因", lambda r: theme.reason_label(r.get("reason")), width=230),
    Column("标识", lambda r: r.get("identity") or r.get("suspected_product_id"), width=200),
    Column("归属", _owner, width=80),
    Column("证据数", lambda r: len(r.get("evidence") or []), sort=lambda r: len(r.get("evidence") or []), width=60),
    Column("路径", lambda r: r.get("path")),
]

COVERAGE_COLUMNS = [
    Column("状态", lambda c: "正常" if c.get("status") == "ok" else "不完整",
           lambda c: theme.AUTH_COLORS["approved"] if c.get("status") == "ok" else theme.AUTH_COLORS["unsanctioned"],
           width=70),
    Column("采集来源", lambda c: c.get("source"), width=520),
    Column("原因", lambda c: "、".join(theme.reason_label(r) for r in c.get("reasons", []))),
]

EVENT_COLUMNS = [
    Column("时间", lambda e: _time(e.get("observed_at")), sort=lambda e: e.get("observed_at"), width=80),
    Column("事件", lambda e: theme.EVENT_LABELS.get(e.get("event_type"), e.get("event_type")),
           lambda e: theme.EVENT_COLORS.get(e.get("event_type")), width=110),
    Column("产品", lambda e: e.get("product_name"), width=170),
    Column("授权", lambda e: theme.auth_label(e.get("authorization")),
           lambda e: theme.AUTH_COLORS.get(e.get("authorization")), width=70),
    Column("说明", lambda e: e.get("detail")),
]
