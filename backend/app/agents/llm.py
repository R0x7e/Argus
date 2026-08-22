"""
LLM 客户端模块

封装与多种 LLM 供应商 API 的交互，集成模型路由和 Token 预算管理。
支持从数据库动态加载供应商配置，回退到环境变量。
"""

import json
import logging
import os
from dataclasses import dataclass
from typing import Any

from app.agents.model_router import ModelRouter
from app.agents.token_budget import TokenBudget

logger = logging.getLogger(__name__)

# API 密钥缺失时的 mock 响应，用于开发和测试环境
_MOCK_RESPONSES: dict[str, str] = {
    "orchestrator": json.dumps({
        "target_profile": {
            "tech_stack": ["unknown"],
            "framework": "unknown",
            "server": "unknown",
        },
        "strategy": "comprehensive_scan",
        "next_action": "hypothesize",
        "reasoning": "[MOCK] 无 API 密钥，返回模拟数据。请在设置页面配置 AI 供应商。",
    }),
    "hypothesizer": json.dumps([
        {
            "type": "xss",
            "description": "[MOCK] 模拟假设 - 反射型 XSS",
            "trigger_path": ["/search?q=<script>"],
            "preconditions": ["搜索功能存在", "无输入过滤"],
            "expected_impact": "用户会话劫持",
            "confidence": 0.5,
            "test_steps": ["发送含脚本标签的搜索请求", "检查响应中是否原样反射"],
            "payloads": ["<script>alert(1)</script>"],
        }
    ]),
    "verifier": json.dumps({
        "hypothesis_id": "mock-hyp-001",
        "verified": False,
        "risk_level": "L0",
        "evidence": {"status_code": 200, "response_diff": "N/A", "timing": "N/A"},
        "reproduction_steps": ["[MOCK] 无法在无 API 密钥环境下执行真实验证"],
        "severity": "low",
        "false_positive_reason": "[MOCK] 模拟数据，非真实验证结果",
    }),
    # 修复(F2.2): expand mock 返回空建议 — LLM 扩展降级为纯规则扩展
    # (discovery 驱动), 不再因 unknown_agent 异常。
    "expand": json.dumps([]),
}

# 修复(F4.1): 已发送的供应商错误事件集合(task_id, model) — 防止事件刷屏
_PROVIDER_ERROR_SENT: set[tuple[str, str]] = set()


async def _emit_provider_error(task_id: str, model_id: str, error: str) -> None:
    """修复(F4.1): 向任务事件流发送供应商错误事件(一次性, 前端可见)"""
    if not task_id:
        return
    key = (task_id, model_id)
    if key in _PROVIDER_ERROR_SENT:
        return
    _PROVIDER_ERROR_SENT.add(key)
    try:
        import asyncio
        from app.agents.emit import emit
        asyncio.ensure_future(emit(
            task_id, "system", "llm_provider_error",
            {"content": f"⚠️ LLM 供应商错误(模型 {model_id}): {error}",
             "model": model_id, "error": error},
        ))
    except Exception:
        pass


def _mock_react_response(messages: list[dict[str, str]]) -> str:
    """修复(F2.1): 生成 react_agent 的 mock 响应 — 从提示词上下文提取
    当前端点/参数/漏洞类型, 返回确定性注入动作。

    设计要点: mock 只产生"动作决策", 观测由真实工具响应决定 —
    若注入无信号(如端点不可注入), 检测层不会确认, 不会"假装挖洞"。
    """
    import json as _json
    context = {}
    for msg in reversed(messages or []):
        content = msg.get("content", "") if isinstance(msg, dict) else ""
        if not isinstance(content, str):
            continue
        for key, label in (("target_url", "目标 URL"), ("current_endpoint", "端点"),
                           ("current_param", "参数"), ("vuln_type", "漏洞类型")):
            if key not in context:
                import re as _re
                m = _re.search(rf"{label}: (.*)", content)
                if m:
                    context[key] = m.group(1).strip()
    endpoint = context.get("current_endpoint", "") or context.get("target_url", "")
    param = context.get("current_param", "N/A")
    vuln = context.get("vuln_type", "")
    if param in ("N/A", "None", ""):
        param = "q"
    payload = _MOCK_PAYLOAD_BY_VULN.get(vuln, "test")
    return _json.dumps({
        "thought": "[MOCK] 执行确定性注入探测",
        "action": "inject_payload",
        "params": {"url": endpoint, "param": param, "payload": payload, "method": "GET"},
    })


# 修复(F2.1): mock 模式下 react_agent 的确定性注入载荷(与探测语义同源)
_MOCK_PAYLOAD_BY_VULN: dict[str, str] = {
    "sql_injection": "' OR '1'='1", "sql_injection_numeric": "1 OR 1=1",
    "xss": "<script>alert(1)</script>", "lfi": "/etc/passwd",
    "path_traversal": "/etc/passwd", "ssrf": "http://127.0.0.1:80",
    "ssti": "{{7*7}}", "rce": ";id", "open_redirect": "https://evil.com",
    "idor": "0",
}


@dataclass
class ProviderConfig:
    """运行时供应商配置（从 DB 或环境变量加载后的内存表示）"""
    provider_type: str  # anthropic | openai | deepseek | zhipu | qwen | custom
    api_key: str
    base_url: str | None = None
    default_model: str | None = None


async def load_active_provider() -> ProviderConfig | None:
    """从数据库加载优先级最高的活跃 LLM 供应商配置"""
    try:
        from sqlalchemy import select

        from app.core.database import async_session_factory
        from app.core.encryption import decrypt_api_key
        from app.models.llm_provider import LLMProvider

        async with async_session_factory() as db:
            stmt = (
                select(LLMProvider)
                .where(LLMProvider.is_active == True)
                .order_by(LLMProvider.priority)
                .limit(1)
            )
            result = await db.execute(stmt)
            provider = result.scalar_one_or_none()
            if not provider:
                return None

            return ProviderConfig(
                provider_type=provider.provider_type,
                api_key=decrypt_api_key(provider.api_key_encrypted),
                base_url=provider.base_url,
                default_model=provider.default_model,
            )
    except Exception as e:
        # 修复(5.2): 异常细分 — 解密失败(如 JWT_SECRET 轮换)必须显式抛错,
        # 不可静默降级成 MOCK 模式(会以假 AI 跑完整扫描)。
        from cryptography.fernet import InvalidToken
        _msg = str(e).lower()
        if isinstance(e, InvalidToken) or "decrypt" in _msg or "invalid token" in _msg:
            logger.error(
                "API Key 解密失败(可能 JWT_SECRET 已轮换导致已存密钥不可解), "
                "拒绝静默降级: %s", e,
            )
            raise
        logger.warning("从数据库加载 LLM 供应商失败，将使用环境变量: %s", e)
        return None


class LLMClient:
    """
    LLM 客户端

    支持多种供应商（Anthropic、OpenAI 兼容接口）：
    - 优先从数据库加载活跃供应商配置
    - 无数据库配置时回退到 ANTHROPIC_API_KEY 环境变量
    - API 密钥缺失时返回 mock 数据（开发模式）
    """

    def __init__(
        self,
        api_key: str | None = None,
        model_router: ModelRouter | None = None,
        token_budget: TokenBudget | None = None,
        provider_config: ProviderConfig | None = None,
    ) -> None:
        self._provider_config = provider_config
        self._explicit_api_key = api_key
        self.model_router = model_router or ModelRouter()
        self.token_budget = token_budget
        self._initialized = False
        self._mock_mode = False
        # 修复(5.3): 初始化并发锁 — 首个周期 ReactExecutorPool 并发调用
        # 同一新客户端时, 原实现置位过早导致其余并发调用跳过初始化,
        # _provider_config 仍为 None → assert 崩溃, 首次批量 ReAct 全部失效
        import asyncio
        self._init_lock = asyncio.Lock()

    async def _ensure_initialized(self) -> None:
        """延迟初始化：首次调用时加载供应商配置"""
        if self._initialized:
            return
        # 修复(5.3): 锁 + 双重检查, 初始化完成后才置位
        async with self._init_lock:
            if self._initialized:
                return

            if self._provider_config:
                self._mock_mode = False
                return

            # 尝试从 DB 加载
            db_provider = await load_active_provider()
            if db_provider:
                self._provider_config = db_provider
                if db_provider.default_model:
                    # 修复(D6): fallback 模型计算 — Anthropic 官方 API 用 haiku;
                    # 非 Anthropic(custom/网关): fallback=primary(网关模型列表未知,
                    # 硬塞 claude-haiku-4-5 反而必失败)。
                    fb_model = db_provider.fallback_model
                    if fb_model is None:
                        fb_model = (
                            None if db_provider.provider_type == "anthropic"
                            else db_provider.default_model
                        )
                    self.model_router.update_default_model(db_provider.default_model, fallback_model=fb_model)
                logger.info(
                    "使用数据库配置的 LLM 供应商: %s (%s)",
                    db_provider.provider_type,
                    db_provider.default_model or "default",
                )
                self._mock_mode = False
                self._initialized = True
                return

            # 回退到环境变量
            env_key = self._explicit_api_key or os.environ.get("ANTHROPIC_API_KEY", "")
            if env_key:
                self._provider_config = ProviderConfig(
                    provider_type="anthropic",
                    api_key=env_key,
                )
                self._mock_mode = False
            else:
                self._mock_mode = True
                logger.warning(
                    "⚠️ 未配置任何 LLM 供应商且 ANTHROPIC_API_KEY 未设置，"
                    "LLM 客户端将运行在 MOCK 模式。"
                )
                # 修复(5.2): mock 模式显式化 — 向任务事件流发出警告,
                # 前端可见(此前静默降级, 扫描结果以假 AI 决策产出却无标识)
                tid = getattr(self, '_current_task_id', '') or ''
                if tid:
                    try:
                        import asyncio
                        from app.agents.emit import emit
                        asyncio.ensure_future(emit(
                            tid, "system", "llm_mock_warning",
                            {"content": "⚠️ LLM 运行在 MOCK 模式: 未配置 LLM 供应商且无 API Key,"
                                        " Agent 决策为模拟数据, 请前往系统设置配置 AI 供应商"},
                        ))
                    except Exception:
                        pass
            self._initialized = True

    async def call(
        self,
        agent: str,
        messages: list[dict[str, str]],
        tools: list[dict[str, Any]] | None = None,
        task_id: str = "",
    ) -> str:
        """
        调用 LLM 获取响应

        Args:
            agent: 调用方 Agent 名称
            messages: 消息列表
            tools: 可选的工具定义列表
            task_id: v2: 关联任务 ID (用于 token 事件下发)

        Returns:
            LLM 响应的文本内容
        """
        self._current_task_id = task_id  # v2
        await self._ensure_initialized()

        # 检查预算
        if self.token_budget and self.token_budget.is_exceeded():
            logger.error("任务 [%s] Token 预算已超限，拒绝调用", self.token_budget.task_id)
            from app.core.exceptions import BudgetExceededError
            raise BudgetExceededError(
                budget_limit=self.token_budget.total_budget,
                current_cost=self.token_budget.spent,
            )

        # Mock 模式
        if self._mock_mode:
            # 修复(F2.1): react_agent 需要基于节点上下文的决策(messages 注入),
            # 其余 agent 用固定 mock 响应(expand 已补空数组)。
            if agent == "react_agent":
                return _mock_react_response(messages)
            return self._get_mock_response(agent)

        # 选择模型
        budget_ratio = self.token_budget.remaining_ratio() if self.token_budget else 1.0
        model_id = self.model_router.select_model(agent, budget_ratio)

        response_text = await self._invoke_llm(model_id, messages, tools)
        return response_text

    async def _invoke_llm(
        self,
        model_id: str,
        messages: list[dict[str, str]],
        tools: list[dict[str, Any]] | None = None,
        max_retries: int = 3,
    ) -> str:
        """实际调用 LLM，包含重试逻辑"""
        import asyncio

        from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

        config = self._provider_config
        assert config is not None

        llm = self._create_llm_instance(config, model_id)

        # 转换消息格式为 LangChain 格式
        lc_messages = []
        for msg in messages:
            role = msg["role"]
            content = msg["content"]
            if role == "system":
                lc_messages.append(SystemMessage(content=content))
            elif role == "user":
                lc_messages.append(HumanMessage(content=content))
            elif role == "assistant":
                lc_messages.append(AIMessage(content=content))

        # 带重试的调用
        last_error: Exception | None = None
        for attempt in range(1, max_retries + 1):
            try:
                if tools:
                    llm_with_tools = llm.bind_tools(tools)
                    response = await llm_with_tools.ainvoke(lc_messages)
                else:
                    response = await llm.ainvoke(lc_messages)

                # 记录 Token 消耗
                # 修复(D2): OpenAI 兼容供应商(DeepSeek/Qwen 等)无 usage_metadata
                # 时按输出字符估算(1 token ≈ 4 字符), 预算对全部供应商生效。
                if self.token_budget:
                    usage = getattr(response, "usage_metadata", None) or {}
                    tokens_in = int(usage.get("input_tokens", 0) or 0)
                    tokens_out = int(usage.get("output_tokens", 0) or 0)
                    if not tokens_out and hasattr(response, "content"):
                        _content = str(response.content)
                        tokens_out = max(1, len(_content) // 4)  # 估算兜底
                    if tokens_in or tokens_out:
                        self.token_budget.consume(
                            agent="llm",
                            tokens_in=tokens_in,
                            tokens_out=tokens_out,
                        )
                    # v2: 下发 token 使用事件到前端
                    try:
                        from app.agents.emit import emit
                        tid = getattr(self, '_current_task_id', '') or 'unknown'
                        budget = self.token_budget
                        await emit(
                            task_id=tid,
                            agent="system",
                            event_type="token_usage",
                            data={
                                "tokens_in": tokens_in,
                                "tokens_out": tokens_out,
                                "cumulative_spent": budget.spent if budget else 0,
                                "cumulative_budget": budget.total_budget if budget else 500000,
                                "remaining_ratio": round(budget.remaining_ratio(), 4) if budget else 1.0,
                            },
                        )
                    except Exception:
                        pass

                # 提取文本内容
                if hasattr(response, "content"):
                    return response.content if isinstance(response.content, str) else str(response.content)
                return str(response)

            except Exception as e:
                last_error = e
                error_msg = str(e).lower()

                if "rate" in error_msg or "429" in error_msg:
                    wait_time = 2 ** attempt
                    logger.warning(
                        "速率限制，第 %d/%d 次重试，等待 %d 秒...",
                        attempt, max_retries, wait_time,
                    )
                    await asyncio.sleep(wait_time)
                    continue

                logger.error("LLM 调用失败 (第 %d/%d 次): %s", attempt, max_retries, str(e))
                # 修复(F4.1): 供应商级错误(403/RegionError/模型不可用) —
                # 1) 向任务事件流发显式事件(前端可见, 用户感知能力降级)
                # 2) 首次失败自动用 fallback 模型重试(而非同一模型原地重试)
                _is_provider_error = (
                    "403" in error_msg or "region" in error_msg
                    or "not available" in error_msg or "billing" in error_msg
                )
                if _is_provider_error:
                    await _emit_provider_error(
                        getattr(self, '_current_task_id', '') or '',
                        model_id, str(e)[:200],
                    )
                    _fb_model = None
                    try:
                        _fb_model = self.model_router.routing_table.get(
                            "react_agent", {}).get("fallback")
                    except Exception:
                        pass
                    if _fb_model and _fb_model != model_id and attempt == 1:
                        logger.warning(
                            "供应商错误, 切换 fallback 模型重试: %s → %s",
                            model_id, _fb_model,
                        )
                        model_id = _fb_model
                        llm = self._create_llm_instance(config, model_id)
                        continue
                # 检测模型名不兼容错误并记录明确日志
                if any(kw in error_msg for kw in ("not found", "does not exist", "not supported", "invalid model")):
                    logger.error("⚠️ 模型名 '%s' 不被供应商 '%s' 支持，请检查 fallback 配置", model_id, config.provider_type)
                if attempt < max_retries:
                    await asyncio.sleep(1)
                    continue

        logger.error("LLM 调用在 %d 次重试后仍然失败: %s", max_retries, last_error)
        raise RuntimeError(f"LLM 调用失败: {last_error}") from last_error

    def _create_llm_instance(self, config: ProviderConfig, model_id: str):
        """根据供应商类型创建对应的 LangChain LLM 实例"""
        # 修复(5.1): 显式超时 — ChatOpenAI 默认 timeout=None 会无限挂起,
        # 一次连接挂起即可拖死整个任务。超时可经 LLM_TIMEOUT_SECONDS 配置。
        from app.config import get_settings
        _timeout = get_settings().LLM_TIMEOUT_SECONDS

        if config.provider_type == "anthropic":
            from langchain_anthropic import ChatAnthropic

            return ChatAnthropic(
                model=model_id,
                api_key=config.api_key,
                max_tokens=4096,
                temperature=0.1,
                timeout=_timeout,
            )
        else:
            # OpenAI 兼容接口（OpenAI / DeepSeek / Qwen / Zhipu / Custom）
            from langchain_openai import ChatOpenAI

            kwargs: dict[str, Any] = {
                "model": model_id,
                "api_key": config.api_key,
                "max_tokens": 4096,
                "temperature": 0.1,
                "timeout": _timeout,
            }
            if config.base_url:
                kwargs["base_url"] = config.base_url

            return ChatOpenAI(**kwargs)

    async def reload_provider_config(self) -> None:
        """修复(D6): 强制重新加载供应商配置(清除缓存, 下次调用生效)。

        用于任务启动时刷新全局单例 — 运行中修改供应商/密钥后,
        新任务应使用最新配置而非首次快照。
        """
        self._initialized = False
        self._provider_config = None
        self._mock_mode = False

    def _get_mock_response(self, agent: str) -> str:
        response = _MOCK_RESPONSES.get(agent, json.dumps({
            "error": "unknown_agent",
            "message": f"[MOCK] 未知 Agent: {agent}",
        }))
        logger.info("[MOCK] Agent [%s] 返回模拟数据", agent)
        return response
