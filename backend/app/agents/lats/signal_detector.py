"""
多类型漏洞信号检测器 (v2/L2-P2a)

Level 0 快速探测的多类型信号检测，覆盖 RCE/XSS/LFI/SSTI/SQLi 等，
替代旧版仅覆盖 SQLi 的 _detect_error_signal。

设计说明:
    - 内部复用 vuln_detection_framework.VULN_DETECTION 的声明式检测规则
      （error_keywords / output_keywords / content_keywords），与
      actions.py 中 _detect_vuln_indicators 的行为保持一致（单一真相源）。
    - 时间盲注类信号不在本模块检测（调用方无 time_ms 参数，
      由调用方基于响应耗时独立判定，见 multi_level_prober._classify）。
    - SignalMatch.confidence 取值: "confirmed"（关键词命中）/ "strong"（payload
      回显反射）/ "weak"（预留）。has_promote_signal 仅认 confirmed/strong。
"""

from dataclasses import dataclass, field

from app.agents.lats.vuln_detection_framework import VULN_DETECTION

# SQL 错误特征库 — 从统一框架的 sql_injection 声明中提取，供向后兼容入口使用
_SQL_ERROR_KEYWORDS: tuple[str, ...] = tuple(
    VULN_DETECTION.get("sql_injection", {})
    .get("detectors", {})
    .get("error_keywords", [])
)

# 可触发 promote 的置信度集合（与 multi_level_prober._classify 的判定一致）
_PROMOTE_CONFIDENCES: frozenset[str] = frozenset({"confirmed", "strong"})

# 反射回显判定的最短 payload 长度，避免过短探测串误报
_MIN_REFLECTION_LEN: int = 4


@dataclass
class SignalMatch:
    """单条信号匹配记录

    Attributes:
        vuln_type: 命中的漏洞类型（如 "rce"、"sql_injection"）
        confidence: 置信度，"confirmed" | "strong" | "weak"
        evidence:   证据描述（命中关键词或说明）
        method:     检测方法（error/output/content/reflection）
        payload:    触发该信号的 payload（可选，便于诊断）
    """

    vuln_type: str
    confidence: str
    evidence: str
    method: str = ""
    payload: str = field(default="", repr=False)

    @property
    def type(self) -> str:
        """兼容别名 — graph.py 诊断事件使用 m.type 读取信号类型。

        与 vuln_type 同义（"type" 为历史调用方命名，vuln_type 为正式属性）。
        """
        return self.vuln_type


def detect_signals(
    body: str,
    vuln_type: str,
    payload_sent: str | None = None,
) -> list[SignalMatch]:
    """在响应体中检测指定漏洞类型的信号。

    检测优先级（与 framework.detect_signal 对齐）:
        1. error 关键词   → confirmed（SQL 报错等）
        2. output 关键词  → confirmed（RCE 回显、LFI 文件内容、XSS 标签等）
        3. content 关键词 → confirmed（SSRF 云元数据等）
        4. payload 原样反射 → strong（XSS/SSTI 探测串反射）

    Args:
        body:        目标响应体
        vuln_type:   当前探测的漏洞类型（框架无此类型时返回空列表）
        payload_sent: 本次发送的探测 payload（用于回显反射判定）

    Returns:
        匹配的信号列表；无信号时为空列表
    """
    body_lower = (body or "").lower()
    framework = VULN_DETECTION.get(vuln_type)
    if not framework:
        return []
    detectors = framework.get("detectors", {})
    matches: list[SignalMatch] = []

    # 1. 错误关键词（数据库报错特征等）→ confirmed
    for kw in detectors.get("error_keywords", []) or []:
        if kw in body_lower:
            matches.append(SignalMatch(
                vuln_type=vuln_type, confidence="confirmed",
                method="error", evidence=kw,
            ))
            return matches

    # 修复(C10): XSS 转义排除 — 若 payload 未原样出现在响应, 而响应中出现
    # HTML 实体/URL 编码特征(&lt; &gt; &quot; &# %3c 等), 说明输入被转义,
    # 输出型关键词(如 <script>alert() 字面串)可能来自页面自身而非反射 —
    # 降级为不确认(由反射判定分支处理), 消除转义页面的误报。
    if vuln_type == "xss" and payload_sent:
        _raw_reflected = payload_sent.strip()
        _escaped_markers = ("&lt;", "&gt;", "&quot;", "&#", "%3c", "%3e", "&amp;lt;")
        if _raw_reflected and _raw_reflected not in body and any(
            e in body_lower for e in _escaped_markers
        ):
            return []

    # 2. 输出回显关键词（RCE uid= / LFI root: / XSS 标签等）→ confirmed
    for kw in detectors.get("output_keywords", []) or []:
        if kw in body_lower:
            matches.append(SignalMatch(
                vuln_type=vuln_type, confidence="confirmed",
                method="output", evidence=kw,
            ))
            return matches

    # 3. 内容关键词（SSRF 元数据 / 文件上传路径等）→ confirmed
    for kw in detectors.get("content_keywords", []) or []:
        if kw in body_lower:
            matches.append(SignalMatch(
                vuln_type=vuln_type, confidence="confirmed",
                method="content", evidence=kw,
            ))
            return matches

    # 4. payload 原样反射（XSS/SSTI 等反射型漏洞的强信号）→ strong
    if payload_sent:
        reflected = payload_sent.strip()
        if len(reflected) >= _MIN_REFLECTION_LEN and reflected in body:
            matches.append(SignalMatch(
                vuln_type=vuln_type, confidence="strong",
                method="reflection", evidence="payload 原样反射",
                payload=payload_sent,
            ))

    return matches


def has_promote_signal(matches: list[SignalMatch]) -> bool:
    """是否含可 promote 的信号（confirmed/strong）。

    与 multi_level_prober._classify 中
    `m.confidence in ("confirmed", "strong")` 的判定保持一致。
    """
    return any(m.confidence in _PROMOTE_CONFIDENCES for m in matches)


def detect_error_signal(body: str) -> str | None:
    """向后兼容入口: SQL 错误串检测。

    原 multi_level_prober 的 sqli_error 信号入口，返回命中的错误关键词
    （truthy 即视为命中），无命中返回 None。
    """
    body_lower = (body or "").lower()
    for kw in _SQL_ERROR_KEYWORDS:
        if kw in body_lower:
            return kw
    return None