"""
SSRF 检测工具模块

检测服务端请求伪造（Server-Side Request Forgery）漏洞。
通过注入内网地址并对比响应差异来判断是否存在 SSRF。
"""

import logging
import time
from typing import Any

import httpx

from .base import BaseTool, ExecutionContext, RiskLevel

logger = logging.getLogger(__name__)

# SSRF 测试用内网地址列表
INTERNAL_URLS = [
    "http://127.0.0.1",
    "http://localhost",
    "http://0.0.0.0",
    "http://[::1]",
    # AWS 元数据服务地址
    "http://169.254.169.254/latest/meta-data/",
    # 常见内网段
    "http://10.0.0.1",
    "http://172.16.0.1",
    "http://192.168.0.1",
    "http://192.168.1.1",
    # 云服务元数据地址
    "http://169.254.169.254/computeMetadata/v1/",  # GCP
    "http://100.100.100.200/latest/meta-data/",     # 阿里云
]

# SSRF 响应中的可疑关键词（表明成功访问了内部资源）
# 修复(C5): 去除 localhost/127.0.0.1/private/internal 等泛词 —
# 页面本身常含这些字样(JS 调试、说明文档), 无基线对比时系统性误报。
# 仅保留高特异性指标; 且检测时要求"注入响应出现而基线响应未出现"。
SSRF_INDICATORS = [
    "ami-id",                    # AWS 元数据
    "instance-id",               # AWS 元数据
    "local-hostname",            # AWS 元数据
    "meta-data",                 # 云服务元数据
    "computeMetadata",           # GCP 元数据
    "root:x:0:0",               # /etc/passwd 内容
]

# 修复(C4): 时间型盲 SSRF 探测目标 — 服务端若发起内网请求且该地址无服务,
# 会因连接超时/重置产生显著延迟(与基线对比)。
TIME_PROBE_URL = "http://127.0.0.1:9/nonexistent-ssrf-probe"  # port 9 (discard) 通常快速拒绝
TIME_PROBE_THRESHOLD_MS = 2000


class SSRFDetectorTool(BaseTool):
    """
    SSRF 检测工具

    通过向目标参数注入内网地址，对比正常响应和注入后响应的差异，
    判断是否存在服务端请求伪造漏洞。
    风险等级 L1（主动探测）。
    """

    name = "ssrf_detect"
    description = "SSRF 检测 - 检测服务端请求伪造漏洞"
    risk_level = RiskLevel.L1

    def get_schema(self) -> dict:
        """返回 SSRF 检测工具的参数 JSON Schema"""
        return {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "目标 URL 地址",
                },
                "param": {
                    "type": "string",
                    "description": "可能存在 SSRF 的参数名称",
                },
                "method": {
                    "type": "string",
                    "description": "HTTP 请求方法",
                    "enum": ["GET", "POST"],
                    "default": "GET",
                },
                "callback_url": {
                    "type": "string",
                    "description": "外部回调 URL（用于带外检测，可选）",
                    "default": "",
                },
            },
            "required": ["url", "param"],
        }

    async def execute(self, params: dict, context: ExecutionContext) -> dict:
        """
        执行 SSRF 检测

        1. 发送正常请求获取基线响应
        2. 逐一注入内网地址，对比响应差异
        3. 检查响应中是否包含内部资源特征

        Args:
            params: {url, param, method, callback_url}
            context: 执行上下文

        Returns:
            {
                success: bool,
                vulnerable: bool,
                evidence: {response_diff, internal_url_tested},
                payload_used: str,
            }
        """
        url = params.get("url", "")
        param = params.get("param", "")
        method = params.get("method", "GET").upper()
        callback_url = params.get("callback_url", "")
        # 修复(C5): 支持认证头(此前 _send_request 无 headers 参数, 认证端点无法测试)
        headers = params.get("headers", {}) or {}

        # 参数校验
        if not url:
            return self._make_error_result("url 参数不能为空")
        if not param:
            return self._make_error_result("param 参数不能为空")

        # 目标白名单校验
        if not self._validate_target(url, context):
            return self._make_error_result(
                f"目标 URL 不在允许的主机白名单内: {url}"
            )

        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(context.timeout),
                verify=False,
                follow_redirects=True,
            ) as client:

                # 修复(C5): 基线改用无害外部地址(与目标请求同构),
                # 并记录基线响应时间(供 C4 时间型盲探测对比)。
                baseline_value = "http://example.com"
                baseline_response = await self._send_request(
                    client, url, param, baseline_value, method, headers=headers
                )
                baseline_text = baseline_response.text if baseline_response else ""
                baseline_status = baseline_response.status_code if baseline_response else 0
                baseline_elapsed_ms = int(
                    (baseline_response.elapsed.total_seconds() * 1000)
                    if baseline_response else 0
                )

                # 构建测试 URL 列表
                test_urls = list(INTERNAL_URLS)
                if callback_url:
                    test_urls.insert(0, callback_url)

                # 逐一测试内网地址
                for internal_url in test_urls:
                    try:
                        inject_response = await self._send_request(
                            client, url, param, internal_url, method, headers=headers
                        )

                        if inject_response is None:
                            continue

                        inject_text = inject_response.text
                        inject_status = inject_response.status_code

                        # 分析响应差异(关键词判定含基线排除)
                        is_vulnerable, diff_info = self._analyze_response(
                            baseline_text, baseline_status,
                            inject_text, inject_status,
                            internal_url,
                        )

                        if is_vulnerable:
                            logger.info(
                                "发现 SSRF 漏洞: url=%s, param=%s, internal=%s",
                                url, param, internal_url,
                            )
                            return {
                                "success": True,
                                "vulnerable": True,
                                "evidence": {
                                    "response_diff": diff_info,
                                    "internal_url_tested": internal_url,
                                    "baseline_status": baseline_status,
                                    "inject_status": inject_status,
                                },
                                "payload_used": internal_url,
                            }

                    except Exception as e:
                        logger.debug(
                            "SSRF 测试载荷发送失败: %s - %s", internal_url, str(e)
                        )
                        continue

                # 修复(C4): 时间型盲 SSRF 弱信号检测 — 服务端若执行了
                # SSRF 请求(即使响应不回流), 探测内网不可达地址会产生
                # 显著延迟。此为弱信号(不自动确认), 供上层/人工参考。
                weak_signal = False
                try:
                    _t_start = time.monotonic()
                    time_probe_resp = await self._send_request(
                        client, url, param, TIME_PROBE_URL, method, headers=headers
                    )
                    _t_elapsed = int((time.monotonic() - _t_start) * 1000)
                    if time_probe_resp is not None:
                        _t_elapsed = int(time_probe_resp.elapsed.total_seconds() * 1000)
                    if baseline_elapsed_ms > 0 and (_t_elapsed - baseline_elapsed_ms) > TIME_PROBE_THRESHOLD_MS:
                        weak_signal = True
                        logger.info(
                            "SSRF 时间型弱信号: url=%s, param=%s, 延迟 %dms(基线 %dms)",
                            url, param, _t_elapsed, baseline_elapsed_ms,
                        )
                except Exception as e:
                    logger.debug("SSRF 时间型探测失败: %s", str(e))

                # 未发现漏洞
                return {
                    "success": True,
                    "vulnerable": False,
                    "evidence": {
                        "response_diff": "",
                        "internal_url_tested": "",
                        "time_based_weak_signal": weak_signal,
                        "baseline_time_ms": baseline_elapsed_ms,
                    },
                    "payload_used": "",
                }

        except httpx.TimeoutException:
            return self._make_error_result(f"请求超时: {url}")
        except Exception as e:
            logger.error("SSRF 检测异常: %s - %s", url, str(e))
            return self._make_error_result(f"检测异常: {str(e)}")

    @staticmethod
    async def _send_request(
        client: httpx.AsyncClient,
        url: str,
        param: str,
        value: str,
        method: str,
        headers: dict | None = None,
    ) -> httpx.Response | None:
        """
        发送带有注入参数的 HTTP 请求

        修复(C5): 支持认证头(认证端点可测试)。

        Args:
            client: HTTP 客户端
            url: 目标 URL
            param: 参数名
            value: 参数值（注入的内网地址）
            method: HTTP 方法
            headers: 附加请求头(可选, 如 Authorization)

        Returns:
            HTTP 响应对象，失败时返回 None
        """
        try:
            _headers = headers or {}
            if method == "GET":
                # 修复(LC3): 注入值 quote 编码(原样拼接含空格/特殊字符时
                # 部分框架/网关会拒收或截断, 造成不可预测假阴性)
                from urllib.parse import quote as _quote
                separator = "&" if "?" in url else "?"
                full_url = f"{url}{separator}{param}={_quote(value)}"
                return await client.get(full_url, headers=_headers)
            else:
                data = {param: value}
                return await client.post(url, data=data, headers=_headers)
        except Exception:
            return None

    @staticmethod
    def _analyze_response(
        baseline_text: str,
        baseline_status: int,
        inject_text: str,
        inject_status: int,
        internal_url: str,
    ) -> tuple[bool, str]:
        """
        分析基线响应和注入响应的差异

        通过以下特征判断 SSRF：
        1. 响应中包含内部资源特征关键词
        2. 响应状态码显著不同
        3. 响应长度显著不同

        Args:
            baseline_text: 基线响应体
            baseline_status: 基线状态码
            inject_text: 注入后响应体
            inject_status: 注入后状态码
            internal_url: 注入的内网地址

        Returns:
            (是否存在漏洞, 差异描述)
        """
        inject_lower = inject_text.lower()

        # 检查响应中是否包含 SSRF 特征关键词
        for indicator in SSRF_INDICATORS:
            if indicator.lower() in inject_lower and indicator.lower() not in baseline_text.lower():
                return True, f"响应中发现内部资源特征: '{indicator}'"

        # 检查状态码差异（基线返回错误但注入返回成功，可能是 SSRF）
        if baseline_status >= 400 and inject_status == 200:
            return True, (
                f"状态码异常变化: 基线={baseline_status}, 注入={inject_status}"
            )

        # 检查响应长度显著差异（注入后内容明显增多）
        len_diff = abs(len(inject_text) - len(baseline_text))
        if len_diff > 500 and len(inject_text) > len(baseline_text):
            # 再确认注入响应中包含敏感内容
            if any(kw in inject_lower for kw in ["root:", "admin", "password", "token", "secret"]):
                return True, (
                    f"响应长度异常增大（差异 {len_diff} 字节）且包含敏感关键词"
                )

        return False, ""
