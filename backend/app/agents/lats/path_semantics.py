"""
路径/参数语义推断模块 — 单一真相源 (v2/L1-P1a)

从 URL 路径名与参数名推断可能的漏洞类型，被 graph.py 与 reward.py 引用。

设计背景:
    - 历史问题 R2: 旧版 graph.py 内部的 kw_map 缺少 "rce" 关键字，
      导致 `/vul/rce/rce_ping.php` 无法推断出 rce 类型。
    - 本模块将路径/参数的关键字映射收敛到单一处，消除 graph.py 与
      reward.py 之间多份关键字字典不一致的问题。
    - 常量与正则从 graph.py 迁移而来（原 _CONFIG_PATH_PATTERNS_V2 /
      _VERSION_CONTROL_RE），graph.py 中的重复定义已删除。
"""

import re
from typing import Final

# 统一从声明式配置中复用参数提示，避免重复定义
# - endpoint_capability.VULN_TYPE_REQUIREMENTS: 各漏洞类型的 param_hints
from app.agents.lats.endpoint_capability import VULN_TYPE_REQUIREMENTS

# ──── P6: 配置/静态文件路径模式 (从 graph.py _CONFIG_PATH_PATTERNS_V2 迁移) ────
# L1-fix: 旧表用 `in` 子串匹配, '.git/'(带斜杠) 漏判 'foo.php/.git'(无斜杠)
# 导致 dir_scan 的 bogus 目录被 _infer_vuln_from_path 误判成 SQLi 端点。
_CONFIG_PATH_PATTERNS: Final[tuple[str, ...]] = (
    '.gitconfig', '.gitignore', '.env', 'dockerfile', 'docker-compose',
    '.htaccess', '.htpasswd', 'robots.txt', 'sitemap', 'composer.lock',
    'package-lock', 'yarn.lock', 'Gemfile.lock', 'Pipfile.lock',
    '.DS_Store', 'web.config', 'web.xml', 'server.xml', 'thumbs.db',
    '.project', '.classpath', '.settings/', 'backup/', 'dump/',
    'phpinfo', 'info.php', 'test.php', 'readme', 'changelog',
    'license', 'copying',
)

# 版本控制目录正则 — 匹配 .git/.svn/.hg/.bzr (后跟 / 或 . 或字符串尾)
# (从 graph.py _VERSION_CONTROL_RE 迁移)
_VERSION_CONTROL_RE: Final = re.compile(r'\.(git|svn|hg|bzr)(?:[/.]|$)')


def is_config_path(path: str) -> bool:
    """P6: 判断是否为配置/静态文件路径（此类路径仅允许 info_disclosure 探测）。

    命中版本控制目录（.git/.svn/.hg/.bzr）或配置文件名即视为配置路径。

    Args:
        path: URL 路径（大小写不敏感）

    Returns:
        True 表示配置/静态文件路径
    """
    path_lower = (path or "").lower()
    if _VERSION_CONTROL_RE.search(path_lower):
        return True
    return any(p in path_lower for p in _CONFIG_PATH_PATTERNS)


# ──── 路径关键词 → 漏洞类型映射 ────
# 源自 graph.py 旧版 kw_map，并在 v2/L1-P1a 中补齐 rce 关键字（治 R2:
# /vul/rce/rce_ping.php 旧 kw_map 推不出 rce）。
_PATH_KW_MAP: Final[dict[str, str]] = {
    "sqli": "sql_injection", "sql": "sql_injection",
    "xss": "xss", "cross": "xss",
    "upload": "file_upload", "file": "lfi",
    "admin": "auth_bypass", "manage": "auth_bypass",
    "api": "idor", "search": "xss", "query": "sql_injection",
    "login": "auth_bypass", "signin": "auth_bypass", "auth": "auth_bypass",
    "redirect": "open_redirect", "callback": "ssrf",
    "download": "path_traversal", "exec": "rce", "cmd": "rce",
    "burteforce": "auth_bypass", "bf_": "auth_bypass",
    "user": "idor", "account": "idor", "order": "idor",
    "overpermission": "idor", "idor": "idor",
    # R2 修复: rce 相关路径关键字
    "rce": "rce", "ping": "rce", "shell": "rce", "run": "rce", "eval": "rce",
}

# 无任何路径关键字命中时的保守兜底类型
_FALLBACK_TYPES: Final[list[str]] = ["info_disclosure", "auth_bypass"]


def infer_vuln_from_path(path: str) -> list[str]:
    """从 URL 路径名推断可能的漏洞类型，不依赖参数发现。

    优先级:
        1. 配置/版本控制路径 → 仅 ["info_disclosure"]
        2. 路径关键字命中 → 按 _PATH_KW_MAP 顺序收集（去重）
        3. 无命中 → 保守兜底 ["info_disclosure", "auth_bypass"]

    Args:
        path: URL 路径（如 "/vul/rce/rce_ping.php"）

    Returns:
        可能的漏洞类型列表（非空）
    """
    path_lower = (path or "").lower()
    if is_config_path(path_lower):
        return ["info_disclosure"]

    types: list[str] = []
    for kw, vt in _PATH_KW_MAP.items():
        if kw in path_lower and vt not in types:
            types.append(vt)
    if not types:
        types = list(_FALLBACK_TYPES)
    return types


def infer_vuln_from_param(param: str) -> list[str]:
    """从参数名推断可能的漏洞类型。

    基于 endpoint_capability.VULN_TYPE_REQUIREMENTS 中声明的 param_hints
    构建映射（单一真相源），与攻击面构建管线的参数语义保持一致。

    Args:
        param: 参数名（如 "cmd"、"id"、"url"）

    Returns:
        可能的漏洞类型列表；参数为空时返回空列表（由调用方兜底）
    """
    p = (param or "").lower().strip()
    if not p:
        return []

    types: list[str] = []
    for vt, req in VULN_TYPE_REQUIREMENTS.items():
        # 参数名包含任一 hint 即视为命中该类型（子串匹配，兼容复合参数名如 user_id）
        for hint in req.get("param_hints", []) or []:
            if hint and hint in p:
                if vt not in types:
                    types.append(vt)
                break
    return types