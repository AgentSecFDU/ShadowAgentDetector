"""Human-readable CLI views; HTTP payloads retain the full machine schema."""
from __future__ import annotations

import shutil
import unicodedata
from datetime import datetime


AUTH = {"approved": "已批准", "forbidden": "已禁止", "unsanctioned": "未批准", "unknown": "待确认"}
TYPES = {"desktop": "客户端", "ai_ide": "AI IDE", "cli": "CLI", "ide_extension": "IDE插件",
         "ai_browser": "AI浏览器", "browser_extension": "浏览器插件"}
REASONS = {
    "invalid_application_manifest": "应用清单损坏或格式不正确",
    "file_unreadable": "文件无法读取", "distribution_metadata_unavailable": "软件包元数据不可用",
    "directory_unreadable": "目录无法读取", "scan_budget_exhausted": "达到扫描资源上限",
    "scan_pending": "首次安装盘点尚未完成", "collector_failed": "安装采集器异常",
    "process_collection_unavailable": "进程信息不可用", "invalid_json": "JSON 清单格式不正确",
    "extension_manifest_unavailable": "插件清单不可用", "package_manifest_unavailable": "软件包清单不可用",
    "uncatalogued_ai_category": "声明了 AI 分类，身份尚未确认", "filename_only": "仅名称相似，缺少身份依据",
    "state_directory_only": "仅有历史状态目录，未确认仍然安装",
    "browser_extension_manifest_unavailable": "浏览器插件清单不可用",
    "application_identity_conflict": "软件标识相互冲突，需复核",
    "socket_collection_failed": "TCP 连接表不可用", "socket_visibility_limited": "当前权限可能看不到其他用户的连接",
    "socket_owner_unavailable": "部分连接缺少进程 PID", "provider_dns_incomplete": "部分模型服务域名未能解析",
    "configuration_only": "发现配置声明，未关联到唯一 Agent 资产",
    "agent_config_invalid": "配置格式无法解析", "config_link_skipped": "已跳过链接或重解析点",
    "config_unexpected_entry": "配置路径的文件类型不符", "config_unreadable": "配置路径不可读",
    "config_record_limit": "达到单文件配置记录上限",
}
CONFIG_TYPES = {"agent_state_directory": "状态目录", "mcp_server_declared": "MCP 声明",
                "model_endpoint_configured": "配置的模型地址", "credential_variable_declared": "密钥变量已声明",
                "credential_variable_referenced": "密钥变量已引用"}
NETWORK_TYPES = {"model_listener": "模型端口监听", "local_model_connection": "连接本机模型",
                 "model_provider_connection": "连接模型服务 IP"}
RESOLUTION = {"disabled": "未启用", "partial": "部分可用", "ok": "正常", "not_needed": "无待匹配的公网 HTTPS 连接",
              "not_run": "未运行"}
EVENTS = {"agent_started": "运行开始", "agent_updated": "运行变化", "agent_stopped": "运行停止",
          "asset_discovered": "发现资产", "asset_changed": "资产变化", "asset_removed": "安装记录移除",
          "runtime_observation_ended": "运行观察结束"}


def clean(value) -> str:
    """Paths and vendor metadata cannot inject terminal control sequences."""
    if value is None or value == "":
        return "—"
    return "".join(c if not unicodedata.category(c).startswith("C") else " " for c in str(value))


def width(value: str) -> int:
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in {"W", "F"} else 1 for c in value)


def wrap(value: str, limit: int) -> list[str]:
    lines, line, used = [], "", 0
    for char in value:
        size = width(char)
        if used + size > limit and line:
            lines.append(line)
            line, used = "", 0
        line += char
        used += size
    return lines + [line]


def table(headers: list[str], rows: list[list[str]], widths: list[int]) -> str:
    def render(row):
        cells = [wrap(clean(value), limit) for value, limit in zip(row, widths)]
        return "\n".join("  ".join((cell[n] if n < len(cell) else "") + " " *
                                 (limit - width(cell[n] if n < len(cell) else ""))
                                 for cell, limit in zip(cells, widths)).rstrip()
                         for n in range(max(map(len, cells))))
    return "\n".join([render(headers), "  ".join("─" * n for n in widths), *[render(row) for row in rows]])


def state(asset: dict) -> str:
    if asset.get("stale"):
        return "旧记录·待复核"
    if asset.get("running") is True:
        return "运行中"
    if asset.get("running") is False:
        return "未观察到运行"
    return "运行未知"


def configuration_line(evidence: dict) -> str:
    parts = [CONFIG_TYPES[evidence["type"]], clean(evidence.get("identity"))]
    if "transport" in evidence:
        flag = evidence.get("enabled_declared")
        parts.extend([clean(evidence["transport"]), "声明启用" if flag is True else
                      "声明禁用" if flag is False else "启停未声明"])
    if evidence.get("origin"):
        parts.append(clean(evidence["origin"]))
    if evidence.get("credential_variables"):
        parts.append("密钥变量 " + clean(", ".join(evidence["credential_variables"])))
    return " · ".join(parts)


def network_lines(report: dict, *, details: bool = False) -> list[str]:
    coverage = report["coverage"]
    signals = report["observations"]
    pending = sum(item["review"] for item in signals)
    lines = ["", f"网络观察 {len(signals)} 项 · 待审 {pending} 项 · "
             f"服务域名解析 {RESOLUTION.get(coverage['provider_resolution'], '未知')}"]
    for reason in coverage["reasons"]:
        lines.append("  • " + REASONS.get(reason, clean(reason)))
    for item in signals:
        host = item.get("remote_ip") or item.get("local_ip") or ""
        if ":" in host:
            host = f"[{host}]"
        port = item.get("remote_port") or item.get("local_port")
        service = item.get("service") or ", ".join(item.get("provider_hosts", [])) or "服务待确认"
        who = item.get("product_name") or item.get("process_name") or "进程未知"
        review = " · 待审" if item["review"] else ""
        server = f" · 服务端 PID {item['server_pid']}" if "server_pid" in item else ""
        label = NETWORK_TYPES[item["type"]]
        if item["type"] == "local_model_connection" and not item.get("service"):
            label = "连接本机待审端口"
        lines.append(f"  • {label} · {clean(who)} (PID {clean(item['pid'])}) · "
                     f"{clean(host)}:{port} · {clean(service)}{server}{review}")
        if details and item.get("executable"):
            lines.append("    " + clean(item["executable"]))
    return lines


def snapshot(output: dict, *, details: bool = False, columns: int | None = None) -> str:
    columns = max(40, columns or shutil.get_terminal_size((120, 24)).columns)
    inventory = output.get("inventory")
    agents = output.get("agents", [])
    reliable = output.get("reliable", True)
    lines = ["Shadow Agent Detector · 扫描结果"]
    if inventory is None:
        lines.append(f"运行检测：{'正常' if reliable else '不可用，结果不完整'}；发现 {len(agents)} 类运行中的 AI。")
        rows = [[clean(a.get("agent_name", a.get("agent_id"))), AUTH.get(a.get("authorization"), "待确认"),
                 ", ".join(map(str, a.get("pids", [a.get("pid")])))] for a in agents]
        if rows:
            lines.append(table(["产品", "授权", "根进程 PID"], rows, [max(16, min(35, columns - 40)), 8, 20]))
        if "network" in output:
            lines.extend(network_lines(output["network"], details=details))
        lines.append("加 --inventory 可同时查看已安装的客户端、CLI 和 IDE 插件。")
        return "\n".join(lines)
    assets = inventory.get("assets", [])
    installed = sum(a.get("installed") is True for a in assets)
    running = sum(a.get("running") is True for a in assets)
    unapproved = sum(a.get("authorization") in {"unsanctioned", "forbidden"} for a in assets)
    review = inventory.get("review_queue", [])
    lines += [f"资产 {len(assets)} 项  |  确认安装 {installed} 项  |  运行中 {running} 项  |  未批准/禁止 {unapproved} 项  |  待审候选 {len(review)} 项",
              f"安装盘点耗时 {inventory.get('duration_seconds', 0):.3f} 秒；进程采集{'正常' if reliable else '不可用'}。"]
    if assets:
        rows = []
        for index, asset in enumerate(assets, 1):
            rows.append([str(index), clean(asset.get("product_name", asset.get("product_id"))),
                         TYPES.get(asset.get("asset_type"), clean(asset.get("asset_type"))),
                         clean(asset.get("version")), AUTH.get(asset.get("authorization"), "待确认"), state(asset)])
        lines.append("")
        if columns >= 96:
            lines.append(table(["#", "产品", "类型", "版本", "授权", "运行状态"], rows,
                               [3, min(32, columns - 71), 8, 16, 8, 18]))
        else:
            for row in rows:
                lines.extend([f"[{row[0]}] {row[1]} ({row[2]})", f"    版本 {row[3]} · {row[4]} · {row[5]}"])
        lines += ["", "安装位置 / 归属（序号对应上表）："]
        for index, asset in enumerate(assets, 1):
            owner = "系统安装" if asset.get("owner") == "system" else clean(asset.get("owner"))
            host = f" · 编辑器 {clean(asset['host_editor'])}" if asset.get("host_editor") else ""
            source = "安装已确认" if asset.get("installed") is True else "仅运行证据"
            lines.append(f"  [{index}] {owner}{host} · {source}")
            lines.extend("      " + part for part in wrap(clean(asset.get("install_path")), columns - 6))
            config = [ev for ev in asset.get("evidence", []) if ev["type"] in CONFIG_TYPES]
            if config and not details:
                lines.append(f"      Agent 配置证据 {len(config)} 项（--details 展开）")
            if details:
                for key in ("asset_id", "install_method", "extension_id", "platform_context", "enabled", "pids"):
                    lines.append(f"      {key}: {clean(asset.get(key))}")
                for evidence in asset.get("evidence", []):
                    if evidence["type"] in CONFIG_TYPES:
                        lines.extend("      " + part for part in wrap(configuration_line(evidence), columns - 6))
                        lines.extend("        " + part for part in wrap(clean(evidence.get("path")), columns - 8))
                        continue
                    identity = evidence.get("identity", evidence.get("value", ""))
                    lines.append("      证据: " + clean(evidence.get("type")) + " · " + clean(identity))
                    for provenance in evidence.get("catalog_provenance", []):
                        lines.append("        来源: " + clean(provenance["source"]) + "@" + clean(provenance["commit"][:7]) +
                                     " · " + clean(provenance["route"]) + f" · {len(provenance['proof'])} 条上游验证记录")
    else:
        lines += ["", "本轮未发现已确认的 AI 资产；请结合下方覆盖情况判断。"]
    if review:
        lines += ["", "待审候选（不计入已确认资产）："]
        for item in review:
            identity = item.get("identity") or item.get("suspected_product_id") or item.get("path")
            lines.append(f"  • {clean(identity)}：{REASONS.get(item.get('reason'), clean(item.get('reason')))}")
            if details:
                lines.append("    " + clean(item.get("path")))
                for evidence in item.get("evidence", []):
                    if evidence["type"] in CONFIG_TYPES:
                        lines.extend("    " + part for part in wrap(configuration_line(evidence), columns - 4))
    if "network" in output:
        lines.extend(network_lines(output["network"], details=details))
    coverage = inventory.get("coverage", {})
    gaps = {k: v for k, v in coverage.items() if v.get("status") != "ok"}
    lines += ["", f"扫描覆盖：{len(coverage) - len(gaps)}/{len(coverage)} 个配置来源读取正常" +
              (f"，{len(gaps)} 个来源不完整：" if gaps else "。")]
    for scope, record in (coverage if details else gaps).items():
        reasons = "、".join(REASONS.get(reason, clean(reason)) for reason in record.get("reasons", [])) or "正常"
        text = f"  • {clean(scope)}：{reasons}"
        lines.extend(wrap(text, columns))
    lines += ["", "说明：运行未知不等于未运行；插件启用和实际 AI 调用尚未确认。",
              "授权按当前策略判断；系统安装不代表已批准。覆盖正常仅针对已配置来源。",
              "查看完整数据：--format json；查看更多依据：--details。"]
    return "\n".join(lines)


def event(record: dict, *, details: bool = False) -> str:
    kind = record.get("event_type")
    timestamp = datetime.now().astimezone().strftime("%H:%M:%S")
    if kind == "network_snapshot":
        return f"[{timestamp}] " + "\n".join(network_lines(record["network"], details=details)[1:])
    if kind == "inventory_snapshot":
        inventory = record["inventory"]
        reliable = inventory.get("coverage", {}).get("runtime", {}).get("status") == "ok"
        return f"\n[{timestamp}] 资产快照\n" + snapshot({"inventory": inventory, "reliable": reliable}, details=details)
    asset = record.get("asset", record.get("agent", {}))
    name = asset.get("product_name", asset.get("agent_name", asset.get("agent_id")))
    line = f"[{timestamp}] {EVENTS.get(kind, clean(kind))} · {clean(name)} · {AUTH.get(asset.get('authorization'), '待确认')}"
    if "running" in asset:
        line += " · " + state(asset)
    if details and asset.get("install_path"):
        line += "\n    " + clean(asset["install_path"])
    return line
