"""界面小部件：统计卡片、分布条、详情 HTML、应用图标。"""
from __future__ import annotations

import html
import json

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import QFrame, QLabel, QVBoxLayout, QWidget

from . import theme


class StatCard(QFrame):
    """总览页统计卡片：标题 + 大号数字 + 左侧色条。"""

    def __init__(self, title: str, color: str, parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        self.setMinimumHeight(92)
        self.setStyleSheet(f"QFrame#card {{ border-left: 4px solid {color}; }}")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        self.title = QLabel(title)
        self.title.setObjectName("cardTitle")
        self.value = QLabel("—")
        self.value.setObjectName("cardValue")
        self.value.setStyleSheet(f"color: {color};")
        self.hint = QLabel("")
        self.hint.setObjectName("muted")
        layout.addWidget(self.title)
        layout.addWidget(self.value)
        layout.addWidget(self.hint)

    def set_value(self, value, hint: str = "") -> None:
        self.value.setText(str(value))
        self.hint.setText(hint)


class DistributionBars(QWidget):
    """横向分布条：每行 标签 | 彩色条 | 数量。"""

    ROW = 26

    def __init__(self, parent=None):
        super().__init__(parent)
        self.rows: list[tuple[str, int, str]] = []
        self.setMinimumHeight(self.ROW * 3)

    def set_rows(self, rows: list[tuple[str, int, str]]) -> None:
        self.rows = rows
        self.setMinimumHeight(max(3, len(rows)) * self.ROW + 4)
        self.update()

    def paintEvent(self, _event) -> None:  # noqa: N802 - Qt API
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if not self.rows:
            painter.setPen(QColor(theme.MUTED))
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "暂无数据")
            return
        total = max(count for _, count, _ in self.rows) or 1
        label_width, count_width = 90, 36
        bar_width = max(10, self.width() - label_width - count_width - 16)
        for row, (label, count, color) in enumerate(self.rows):
            top = row * self.ROW + 4
            painter.setPen(QColor(theme.TEXT))
            painter.drawText(QRectF(0, top, label_width, 18), Qt.AlignmentFlag.AlignVCenter, label)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(theme.SURFACE_ALT))
            painter.drawRoundedRect(QRectF(label_width, top + 4, bar_width, 10), 5, 5)
            painter.setBrush(QColor(color))
            painter.drawRoundedRect(QRectF(label_width, top + 4, max(10, bar_width * count / total), 10), 5, 5)
            painter.setPen(QColor(theme.TEXT))
            painter.drawText(QRectF(label_width + bar_width + 8, top, count_width, 18),
                             Qt.AlignmentFlag.AlignVCenter, str(count))


def make_icon(color: str = theme.ACCENT, size: int = 128) -> QIcon:
    """用 QPainter 绘制盾牌图标，避免依赖图片资源文件。"""
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    s = size / 100
    path = QPainterPath(QPointF(50 * s, 6 * s))
    path.lineTo(88 * s, 20 * s)
    path.cubicTo(88 * s, 60 * s, 72 * s, 82 * s, 50 * s, 95 * s)
    path.cubicTo(28 * s, 82 * s, 12 * s, 60 * s, 12 * s, 20 * s)
    path.closeSubpath()
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor(color))
    painter.drawPath(path)
    painter.setPen(QPen(QColor(theme.BG), 7 * s))
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.drawEllipse(QPointF(46 * s, 46 * s), 15 * s, 15 * s)
    painter.drawLine(QPointF(57 * s, 57 * s), QPointF(70 * s, 70 * s))
    painter.setFont(QFont("Helvetica", int(16 * s), QFont.Weight.Bold))
    painter.end()
    return QIcon(pixmap)


# ---------- 详情面板 HTML ----------

def _esc(value) -> str:
    return "—" if value is None or value == "" else html.escape(str(value))


def _badge(text: str, color: str) -> str:
    return (f"<span style='color:{color}; border:1px solid {color}; border-radius:3px;'>"
            f"&nbsp;{_esc(text)}&nbsp;</span>")


def _rows(pairs: list[tuple[str, object]]) -> str:
    body = "".join(f"<tr><td style='color:{theme.MUTED}; padding:2px 14px 2px 0;'>{_esc(k)}</td>"
                   f"<td>{v if isinstance(v, str) and v.startswith('<span') else _esc(v)}</td></tr>"
                   for k, v in pairs)
    return f"<table cellspacing=0>{body}</table>"


def _evidence_line(item: dict) -> str:
    kind = item.get("type", "")
    label = theme.config_label(kind)
    value = item.get("identity") or item.get("value") or ""
    extras = []
    for key in ("transport", "origin"):
        if item.get(key):
            extras.append(str(item[key]))
    if item.get("credential_variables"):
        extras.append("密钥变量 " + ", ".join(item["credential_variables"]))
    if item.get("path"):
        extras.append(str(item["path"]))
    if item.get("catalog_provenance"):
        extras.append("指纹来源 arthur-ai/ai-detection-spec")
    tail = f"<br><span style='color:{theme.MUTED}'>{_esc(' · '.join(extras))}</span>" if extras else ""
    return f"<li><b>{_esc(label)}</b>：{_esc(value)}{tail}</li>"


def _evidence(items: list[dict], limit: int = 40) -> str:
    if not items:
        return f"<p style='color:{theme.MUTED}'>无证据记录</p>"
    lines = "".join(_evidence_line(item) for item in items[:limit])
    more = f"<p style='color:{theme.MUTED}'>… 另有 {len(items) - limit} 条</p>" if len(items) > limit else ""
    return f"<ul style='margin-left:-20px'>{lines}</ul>{more}"


def asset_html(asset: dict | None) -> str:
    if not asset:
        return f"<p style='color:{theme.MUTED}'>选择一行查看详情</p>"
    auth = asset.get("authorization")
    pairs = [
        ("产品", f"{asset.get('product_name')}（{asset.get('product_id')}）"),
        ("类型", theme.type_label(asset.get("asset_type"))),
        ("版本", asset.get("version")),
        ("授权", _badge(theme.auth_label(auth), theme.AUTH_COLORS.get(auth, theme.MUTED))),
        ("运行", theme.run_label(asset)),
        ("安装", {True: "已确认", None: "仅运行证据", False: "否"}.get(asset.get("installed"), "—")),
        ("PID", ", ".join(map(str, asset.get("pids") or [])) or None),
        ("归属", asset.get("owner")),
        ("编辑器", asset.get("host_editor")),
        ("插件 ID", asset.get("extension_id")),
        ("安装方式", asset.get("install_method")),
        ("安装位置", asset.get("install_path")),
        ("置信度", theme.CONFIDENCE.get(asset.get("confidence"), asset.get("confidence"))),
        ("资产 ID", asset.get("asset_id")),
    ]
    related = "".join(f"<li>{_esc(p)}</li>" for p in asset.get("related_paths") or [])
    related_html = f"<h4>关联路径</h4><ul style='margin-left:-20px'>{related}</ul>" if related else ""
    return (f"<h3 style='color:{theme.ACCENT}'>{_esc(asset.get('product_name'))}</h3>{_rows(pairs)}"
            f"<h4>证据（{len(asset.get('evidence') or [])}）</h4>{_evidence(asset.get('evidence') or [])}"
            f"{related_html}")


def agent_html(agent: dict | None) -> str:
    if not agent:
        return f"<p style='color:{theme.MUTED}'>选择一行查看详情</p>"
    auth = agent.get("authorization")
    pairs = [
        ("产品", f"{agent.get('agent_name')}（{agent.get('agent_id')}）"),
        ("授权", _badge(theme.auth_label(auth), theme.AUTH_COLORS.get(auth, theme.MUTED))),
        ("置信度", f"{theme.CONFIDENCE.get(agent.get('confidence'), agent.get('confidence'))}"
                   f"（score {agent.get('score', '—')}）"),
        ("进程", ", ".join(map(str, agent.get("pids") or [agent.get("pid")]))),
    ]
    rows = "".join(
        f"<tr><td>{_esc(o.get('pid'))}</td><td>{_esc(o.get('owner'))}</td>"
        f"<td>{_esc(o.get('script_path') or o.get('exe'))}</td></tr>"
        for o in agent.get("observations") or [])
    table = (f"<table cellspacing=4><tr style='color:{theme.MUTED}'><td>PID</td><td>用户</td><td>路径</td></tr>"
             f"{rows}</table>")
    return (f"<h3 style='color:{theme.ACCENT}'>{_esc(agent.get('agent_name'))}</h3>{_rows(pairs)}"
            f"<h4>识别证据</h4>{_evidence(agent.get('evidence') or [])}<h4>进程观察</h4>{table}")


def review_html(item: dict | None) -> str:
    if not item:
        return f"<p style='color:{theme.MUTED}'>选择一行查看详情</p>"
    known = {"kind", "reason", "path", "owner", "evidence", "identity", "suspected_product_id"}
    pairs = [("类型", theme.REVIEW_KINDS.get(item.get("kind"), item.get("kind"))),
             ("原因", theme.reason_label(item.get("reason"))),
             ("标识", item.get("identity")), ("疑似产品", item.get("suspected_product_id")),
             ("归属", item.get("owner")), ("路径", item.get("path"))]
    pairs += [(key, json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else value)
              for key, value in item.items() if key not in known]
    evidence = item.get("evidence") or []
    return (f"<h3 style='color:{theme.ACCENT}'>待审候选</h3>{_rows(pairs)}"
            + (f"<h4>证据（{len(evidence)}）</h4>{_evidence(evidence)}" if evidence else ""))
