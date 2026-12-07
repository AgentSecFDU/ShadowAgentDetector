"""深色 SOC 风格主题、配色与中文标签映射。"""
from __future__ import annotations

from ..console import AUTH, CONFIG_TYPES, EVENTS, REASONS, TYPES

# 基础配色
BG = "#0f1623"
SURFACE = "#172131"
SURFACE_ALT = "#1d2a3d"
BORDER = "#26364d"
TEXT = "#d8e1ee"
MUTED = "#8394ad"
ACCENT = "#22c3d6"

AUTH_COLORS = {"approved": "#34c37a", "unsanctioned": "#f0a33a", "forbidden": "#ef5a5a", "unknown": "#8394ad"}
RUN_COLORS = {True: "#22c3d6", False: "#5d6d85", None: "#8394ad"}
TYPE_COLORS = {"desktop": "#7c8cff", "ai_ide": "#22c3d6", "cli": "#34c37a", "ide_extension": "#f0a33a",
               "ai_browser": "#d36bff", "browser_extension": "#ff7aa8"}
EVENT_COLORS = {"asset_discovered": ACCENT, "asset_changed": "#f0a33a", "asset_removed": "#ef5a5a",
                "runtime_observation_ended": MUTED, "agent_started": "#34c37a", "agent_stopped": MUTED}

EVENT_LABELS = {**EVENTS, "scan_imported": "导入扫描结果"}
REVIEW_KINDS = {"ide_extension": "IDE 插件", "agent_configuration": "Agent 配置", "cli": "CLI",
                "state_directory": "状态目录", "application": "应用", "browser_extension": "浏览器插件"}
CONFIDENCE = {"high": "高", "medium": "中", "low": "低"}


def auth_label(value: str | None) -> str:
    return AUTH.get(value or "unknown", "待确认")


def type_label(value: str | None) -> str:
    return TYPES.get(value or "", value or "—")


def reason_label(value: str | None) -> str:
    return REASONS.get(value or "", value or "—")


def run_label(asset: dict) -> str:
    if asset.get("stale"):
        return "旧记录·待复核"
    return {True: "运行中", False: "未运行"}.get(asset.get("running"), "未知")


def config_label(value: str) -> str:
    return CONFIG_TYPES.get(value, value)


STYLESHEET = f"""
* {{ font-size: 13px; color: {TEXT}; }}
QMainWindow, QWidget#root, QStackedWidget > QWidget {{ background: {BG}; }}
QToolBar {{ background: {SURFACE}; border: none; border-bottom: 1px solid {BORDER}; padding: 6px; spacing: 8px; }}
QStatusBar {{ background: {SURFACE}; color: {MUTED}; border-top: 1px solid {BORDER}; }}
QStatusBar QLabel {{ color: {MUTED}; }}
QMenuBar {{ background: {SURFACE}; }}
QMenuBar::item:selected, QMenu::item:selected {{ background: {SURFACE_ALT}; }}
QMenu {{ background: {SURFACE}; border: 1px solid {BORDER}; }}
QLabel#title {{ font-size: 15px; font-weight: 600; color: {ACCENT}; }}
QLabel#pageTitle {{ font-size: 18px; font-weight: 600; }}
QLabel#muted {{ color: {MUTED}; }}
QListWidget#sidebar {{ background: {SURFACE}; border: none; border-right: 1px solid {BORDER};
    padding-top: 8px; outline: 0; }}
QListWidget#sidebar::item {{ padding: 10px 18px; border-left: 3px solid transparent; color: {MUTED}; }}
QListWidget#sidebar::item:selected {{ background: {SURFACE_ALT}; color: {TEXT}; border-left: 3px solid {ACCENT}; }}
QListWidget#sidebar::item:disabled {{ color: #4a5970; }}
QFrame#card, QFrame#panel {{ background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}
QLabel#cardValue {{ font-size: 28px; font-weight: 700; }}
QLabel#cardTitle {{ color: {MUTED}; }}
QPushButton {{ background: {SURFACE_ALT}; border: 1px solid {BORDER}; border-radius: 6px; padding: 6px 14px; }}
QPushButton:hover {{ border-color: {ACCENT}; }}
QPushButton:disabled {{ color: {MUTED}; }}
QPushButton#primary {{ background: {ACCENT}; color: #04202a; font-weight: 600; border: none; }}
QPushButton#primary:disabled {{ background: #1b5d68; color: #9fbcc4; }}
QLineEdit, QComboBox, QSpinBox {{ background: {SURFACE_ALT}; border: 1px solid {BORDER}; border-radius: 6px;
    padding: 5px 8px; }}
QComboBox QAbstractItemView {{ background: {SURFACE}; border: 1px solid {BORDER};
    selection-background-color: {SURFACE_ALT}; }}
QCheckBox::indicator {{ width: 14px; height: 14px; border: 1px solid {BORDER}; border-radius: 3px;
    background: {SURFACE_ALT}; }}
QCheckBox::indicator:checked {{ background: {ACCENT}; border-color: {ACCENT}; }}
QTableView {{ background: {SURFACE}; alternate-background-color: {SURFACE_ALT}; border: 1px solid {BORDER};
    border-radius: 6px; gridline-color: {BORDER}; selection-background-color: #23465c; }}
QHeaderView::section {{ background: {SURFACE_ALT}; color: {MUTED}; border: none;
    border-bottom: 1px solid {BORDER}; padding: 6px; font-weight: 600; }}
QTextBrowser {{ background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 6px; padding: 6px; }}
QSplitter::handle {{ background: {BG}; }}
QScrollBar:vertical {{ background: {SURFACE}; width: 10px; }}
QScrollBar::handle:vertical {{ background: {BORDER}; border-radius: 5px; min-height: 24px; }}
QScrollBar:horizontal {{ background: {SURFACE}; height: 10px; }}
QScrollBar::handle:horizontal {{ background: {BORDER}; border-radius: 5px; min-width: 24px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
"""
