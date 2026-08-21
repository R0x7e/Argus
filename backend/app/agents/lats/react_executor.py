"""
ReAct 执行器

实现 Thought → Action → Observation 循环的核心运行时。
每个 ReAct Agent 在搜索树的一个节点上执行，深度探索一条攻击路径。
支持并发执行多条路径。
"""

import asyncio
import json
import logging
from dataclasses import dataclass, field
from typing import Any

from app.agents.emit import emit
from app.agents.llm import LLMClient
from app.tools.base import ExecutionContext

from .actions import ActionType, Observation, execute_action
from .prompts import REACT_SYSTEM_PROMPT, build_react_prompt
from .reward import compute_reward
from .search_tree import NodeState, SearchNode, ThoughtStep, ToolCall

logger = logging.getLogger(__name__)


@dataclass
class ReactResult:
    """ReAct Agent 执行结果"""
    node_id: str
    status: str  # "finding" | "exhausted" | "backtrack" | "step_limit" | "error"
    steps: list[ThoughtStep] = field(default_factory=list)
    reward: float = 0.0
    finding: dict = field(default_factory=dict)
    error: str = ""
    # P0-5: 增加 tool_results 和 new_facts 字段, 传递给 expand 节点
    tool_results: list[dict] = field(default_factory=list)
    new_facts: list[str] = field(default_factory=list)


# 修复(LB3): finding 奖励按严重度分级(单调映射, 不破坏 UCB 选择方向)。
# 原实现 finding 路径 reward 恒为 1.0, critical 与 low 同值,
# 回传统计无法区分严重度。
_SEVERITY_REWARD_MAP: dict[str, float] = {
    "critical": 1.0, "high": 0.9, "medium": 0.7, "low": 0.5, "info": 0.4,
}


def _finding_reward(finding) -> float:
    """按 finding 严重度计算奖励(缺省按 medium 0.7 处理)"""
    sev = ""
    if isinstance(finding, dict):
        sev = str(finding.get("severity", ""))
    return _SEVERITY_REWARD_MAP.get(sev, 0.7)


def _parse_react_response(response_text: str) -> dict:
    """解析 LLM 的 ReAct 响应为结构化数据"""
    try:
        result = json.loads(response_text)
        if isinstance(result, dict) and "action" in result:
            return result
    except json.JSONDecodeError:
        pass

    # 尝试从 markdown code block 中提取
    try:
        start = response_text.find("{")
        end = response_text.rfind("}") + 1
        if start >= 0 and end > start:
            result = json.loads(response_text[start:end])
            if isinstance(result, dict) and "action" in result:
                return result
    except json.JSONDecodeError:
        pass

    logger.warning("无法解析 ReAct 响应: %s", response_text[:200])
    return {
        "thought": "响应解析失败，请求回溯",
        "action": "backtrack",
        "params": {},
    }


async def _maybe_record_to_knowledge(
    observation,  # Observation
    action_str: str,
    action_params: dict,
    node,  # SearchNode
    step_idx: int,
    shared_knowledge=None,
    task_id: str = "",  # v2/L4-P4a: 用于 emit 失败事件
) -> None:
    """P2-4: 从 Observation 中提取知识并写入节点状态 (供 expand 节点使用)

    L4-fix: 同时写入 SharedKnowledge 单例, 修复跨分支知识断流
    (旧实现 knowledge_stats 恒为 0)。
    v2/L4-P4a: 异常不再静默吞 — emit knowledge_record_failed 事件,
    治上轮 except:pass 让 RuntimeWarning 默默刷屏的问题。
    """
    from app.agents.emit import emit
    try:
        # 1. 提取有效参数信息
        if observation.success and observation.tool_call:
            tool_name = observation.tool_call.get("tool", "")
            tool_result = observation.tool_call.get("result", {})
            if tool_name == "http_request" and isinstance(tool_result, dict):
                if observation.new_info_gained and not observation.same_as_baseline:
                    param = action_params.get("param", "")
                    if param and hasattr(node, 'state'):
                        if not hasattr(node.state, '_effective_params'):
                            node.state._effective_params = set()
                        node.state._effective_params.add(param)
                    # L4: 同步到 SharedKnowledge (await, 避免再次未 await)
                    if shared_knowledge and param:
                        try:
                            await shared_knowledge.record_param(
                                param,
                                endpoint=node.state.current_endpoint or "",
                                context="query" if str(action_params.get("method", "")).upper() != "POST" else "body",
                            )
                        except Exception as _pe:
                            if task_id:
                                try:
                                    await emit(task_id, "lats_react", "knowledge_record_failed",
                                               {"field": "record_param", "error": str(_pe)[:120]})
                                except Exception:
                                    pass

        # 2. 提取 WAF/过滤规则
        if observation.filter_rules:
            blocked = observation.filter_rules.get("blocked", [])
            allowed = observation.filter_rules.get("allowed", [])
            if (blocked or allowed) and hasattr(node, 'state'):
                if not hasattr(node.state, '_waf_rules'):
                    node.state._waf_rules = {}
                node.state._waf_rules["blocked"] = blocked
                node.state._waf_rules["allowed"] = allowed
            if shared_knowledge and (blocked or allowed):
                try:
                    shared_knowledge.waf_profile["filtered_chars"] = list(
                        set((shared_knowledge.waf_profile.get("filtered_chars", []) or []) + blocked)
                    )
                    shared_knowledge.waf_profile["allowed_chars"] = list(
                        set((shared_knowledge.waf_profile.get("allowed_chars", []) or []) + allowed)
                    )
                    if blocked:
                        shared_knowledge.waf_profile["detected"] = True
                except Exception as _we:
                    if task_id:
                        try:
                            await emit(task_id, "lats_react", "knowledge_record_failed",
                                       {"field": "waf_profile", "error": str(_we)[:120]})
                        except Exception:
                            pass

        # 3. 提取错误信息泄露
        if observation.error_message_leaked and hasattr(node, 'state'):
            if not hasattr(node.state, '_error_leaks'):
                node.state._error_leaks = []
            node.state._error_leaks.append({
                "step": step_idx,
                "action": action_str,
                "params": action_params,
                "observation": observation.summary[:200],
            })

        # 4. 提取漏洞信号 (非确认但可疑)
        if observation.new_facts:
            for fact in observation.new_facts:
                fact_lower = fact.lower() if isinstance(fact, str) else ""
                if any(kw in fact_lower for kw in ("反射", "reflected", "错误", "error", "延迟", "delay", "差异", "diff")):
                    if hasattr(node, 'state'):
                        if not hasattr(node.state, '_vuln_signals'):
                            node.state._vuln_signals = []
                        node.state._vuln_signals.append(fact[:200])
                    # L4: 同步到 SharedKnowledge.vuln_signals
                    if shared_knowledge:
                        try:
                            await shared_knowledge.record_vuln_signal(
                                endpoint=node.state.current_endpoint or "",
                                param=node.state.current_param or action_params.get("param", "") or "",
                                vuln_type=node.state.vuln_type or "",
                                signal_type="error_leaked" if "error" in fact_lower or "错误" in fact_lower else "other",
                                evidence=fact[:200],
                                source_node_id=node.id,
                            )
                        except Exception as _ve:
                            if task_id:
                                try:
                                    await emit(task_id, "lats_react", "knowledge_record_failed",
                                               {"field": "record_vuln_signal", "error": str(_ve)[:120]})
                                except Exception:
                                    pass

    except Exception as _ke:
        # v2/L4-P4a: 不再静默 — emit 失败事件 (治 RuntimeWarning 默默刷屏)
        logger.warning("knowledge record failed: %s", _ke)
        if task_id:
            try:
                await emit(task_id, "lats_react", "knowledge_record_failed",
                           {"field": "outer", "error": str(_ke)[:120],
                            "node_id": getattr(node, 'id', '')})
            except Exception:
                pass

async def react_agent_loop(
    node: SearchNode,
    context: ExecutionContext,
    llm: LLMClient,
    max_steps: int = 8,
    steering_directives: list[str] | None = None,
) -> ReactResult:
    """
    一个 ReAct Agent 在给定节点上执行 Thought-Action-Observation 循环。

    终止条件：
    - 确认漏洞 → 返回 finding
    - Agent 请求 backtrack → 返回 backtrack
    - Agent 请求 give_up → 返回 exhausted
    - 步数耗尽 → 返回 step_limit
    - 异常 → 返回 error
    """
    state = node.state.copy()
    steps: list[ThoughtStep] = []
    accumulated_reward = 0.0
    consecutive_no_info = 0
    consecutive_tool_errors = 0  # v17: 连续工具异常计数
    # P0-5: 收集 tool_results 和 new_facts 传递给 expand 节点
    all_tool_results: list[dict] = []
    all_new_facts: list[str] = []

    for step_idx in range(max_steps):
        # P2: 端点步数预算检查
        current_ep = node.state.current_endpoint or "/"
        budget_result = {"can_continue": True}
        try:
            if hasattr(context, 'shared_knowledge') and context.shared_knowledge:
                budget_result = context.shared_knowledge.record_endpoint_step(
                    current_ep, had_new_info=(consecutive_no_info == 0 and step_idx > 0)
                )
        except Exception:
            pass
        if not budget_result.get("can_continue", True):
            logger.info("P2: 端点步数超限 %s: %s", current_ep, budget_result.get("reason"))
            # 修复(3.3): ReactResult 无 reason/total_steps 字段 —
            # 原代码(接线前死分支)一旦触发会 TypeError。改为复用 error 字段。
            return ReactResult(
                node_id=node.id, status="exhausted",
                reward=accumulated_reward,
                error=f"端点预算耗尽: {budget_result.get('reason')}",
                steps=steps,
                new_facts=all_new_facts,
            )
        # === Thought: 调用 LLM 决定下一步 ===
        state_dict = {
            "target_url": state.target_url,
            "current_endpoint": state.current_endpoint,
            "current_param": state.current_param,
            "vuln_type": state.vuln_type,
            "known_facts": state.known_facts[-15:],
            # L2/PR-3: 传端点能力给 prompt, 让 LLM 用 POST + 完整表单字段
            "http_method": (getattr(node, "endpoint_metadata", {}) or {}).get("http_method", "GET"),
            "form_fields": (getattr(node, "endpoint_metadata", {}) or {}).get("form_fields", []),
        }

        step_history = [
            {
                "thought": s.thought,
                "action": s.action,
                "action_params": s.action_params,
                "observation": s.observation,
            }
            for s in steps[-5:]
        ]

        # v22-fix: 查询 SharedKnowledge 获取跨Agent成功攻击向量
        shared_hints = ""
        try:
            from .shared_knowledge import SharedKnowledge
            if hasattr(node.state, 'shared_knowledge') and node.state._shared_knowledge:
                sk = node.state._shared_knowledge
                shared_hints = sk.format_agent_hints(
                    state.target_url or state.current_endpoint,
                    max_hints=3
                )
        except Exception:
            pass

        user_prompt = build_react_prompt(
            state_dict, step_history, {"depth": node.depth + step_idx},
            steering_directives=steering_directives,
        )

        # v22: 将跨Agent发现注入到 user prompt
        if shared_hints:
            user_prompt = shared_hints + "\n\n" + user_prompt

        # P1-3: 格式化系统提示词，插入当前漏洞类型
        vuln_type = node.state.vuln_type or "通用漏洞"
        system_prompt = REACT_SYSTEM_PROMPT.replace("{vuln_type}", vuln_type)

        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

        try:
            response_text = await llm.call(
                agent="react_agent", messages=messages,
                task_id=context.task_id,
            )
        except Exception as e:
            logger.error("ReAct LLM 调用失败: %s", str(e))
            # 安全网: LLM 不可用时对明确 vuln_type 的节点执行确定性检测
            _fb_vuln_type = state.vuln_type if hasattr(state, 'vuln_type') else ''
            _fb_param = state.current_param if hasattr(state, 'current_param') else ''
            _fb_target_url = state.target_url if hasattr(state, 'target_url') else ''
            if _fb_param and _fb_vuln_type == "sql_injection" and _fb_target_url:
                try:
                    _fb_obs = await execute_action(
                        "sqli_detect", {"url": _fb_target_url, "param": _fb_param, "method": "GET"},
                        context, state,
                    )
                    if _fb_obs.vuln_confirmed:
                        steps.append(ThoughtStep(
                            thought="LLM 不可用，执行确定性 sqli_detect 降级检测",
                            action="sqli_detect", action_params={"url": _fb_target_url, "param": _fb_param},
                            observation=_fb_obs.summary,
                        ))
                        return ReactResult(
                            node_id=node.id, status="finding", steps=steps,
                            reward=_finding_reward(_fb_obs.finding), finding=_fb_obs.finding,
                            tool_results=[_fb_obs.tool_call] if _fb_obs.tool_call else [],
                            new_facts=_fb_obs.new_facts,
                        )
                except Exception:
                    pass
            return ReactResult(
                node_id=node.id,
                status="error",
                steps=steps,
                reward=accumulated_reward,
                error=str(e),
            )

        parsed = _parse_react_response(response_text)
        thought = parsed.get("thought", "")
        action_str = parsed.get("action", "give_up")
        action_params = parsed.get("params", {})

        # L2/PR-3: 注入端点能力默认值 — LLM 常默认 GET, 但 POST-only 端点
        # 用 GET 永远打不到注入点 (Pikachu sqli_id 只认 POST id)。
        # 对 inject/batch_inject 类动作, 若 LLM 未显式指定 method, 用节点
        # capability 的 http_method 默认; 并补全 form_fields 供 POST body 重构。
        if action_str in ("inject_payload", "batch_inject", "sqli_detect"):
            _cap_meta = getattr(node, "endpoint_metadata", {}) or {}
            _cap_method = str(_cap_meta.get("http_method", "")).upper()
            _cap_ff = list(_cap_meta.get("form_fields", []) or [])
            if _cap_method == "POST" and not action_params.get("method"):
                action_params["method"] = "POST"
            if _cap_method == "POST" and _cap_ff and not action_params.get("form_fields"):
                action_params["form_fields"] = _cap_ff
            # url 缺失时用节点端点 URL
            if not action_params.get("url"):
                _ep = node.state.current_endpoint or ""
                if _ep:
                    action_params["url"] = _ep

        # === 控制动作处理 ===
        if action_str == ActionType.BACKTRACK or action_str == "backtrack":
            steps.append(ThoughtStep(
                thought=thought,
                action="backtrack",
                action_params={},
                observation="请求回溯",
                reward=0.0,
            ))
            await emit(
                task_id=context.task_id, agent="lats_react", event_type="react_step",
                data={"node_id": node.id, "step": step_idx, "thought": thought,
                      "action": "backtrack", "action_params": {}, "observation": "请求回溯",
                      "success": True, "reward": 0.0, "new_facts": [], "vuln_confirmed": False,
                      "duration_ms": 0, "tool_name": ""},
            )
            return ReactResult(
                node_id=node.id,
                status="backtrack",
                steps=steps,
                reward=accumulated_reward,
            )

        if action_str == ActionType.GIVE_UP or action_str == "give_up":
            steps.append(ThoughtStep(
                thought=thought,
                action="give_up",
                action_params={},
                observation="放弃当前路径",
                reward=0.0,
            ))
            await emit(
                task_id=context.task_id, agent="lats_react", event_type="react_step",
                data={"node_id": node.id, "step": step_idx, "thought": thought,
                      "action": "give_up", "action_params": {}, "observation": "放弃当前路径",
                      "success": True, "reward": 0.0, "new_facts": [], "vuln_confirmed": False,
                      "duration_ms": 0, "tool_name": ""},
            )
            return ReactResult(
                node_id=node.id,
                status="exhausted",
                steps=steps,
                reward=accumulated_reward,
            )

        if action_str == ActionType.REPORT_FINDING or action_str == "report_finding":
            # 修复(3.2): 证据门禁 — LLM 直接 report_finding 必须基于本节点
            # ReAct 循环内真实的成功工具调用(不可无证据凭空报告漏洞)。
            # 无证据 → 拒绝并引导继续验证, 防止幻觉污染最终报告。
            has_tool_evidence = any(
                tc.success for tc in state.tool_history
            )
            if not has_tool_evidence:
                logger.info(
                    "report_finding 被证据门禁拒绝 (task=%s node=%s): 无成功工具调用",
                    context.task_id, node.id,
                )
                steps.append(ThoughtStep(
                    thought=thought,
                    action="report_finding",
                    action_params=action_params,
                    observation="报告被拒绝: 缺少可复现的工具证据, 请先执行验证工具",
                    reward=-0.1,
                ))
                return ReactResult(
                    node_id=node.id,
                    status="backtrack",
                    steps=steps,
                    reward=-0.1,
                    error="report_finding_rejected_no_tool_evidence",
                )

            # 门禁通过: 注入 tool_verified 证据标记(供 graph 侧二次校验)
            finding_payload = dict(action_params)
            finding_payload.setdefault("evidence", {})
            finding_payload["evidence"] = {**finding_payload["evidence"], "tool_verified": True}

            steps.append(ThoughtStep(
                thought=thought,
                action="report_finding",
                action_params=finding_payload,
                observation="提交漏洞发现",
                reward=1.0,
            ))
            await emit(
                task_id=context.task_id, agent="lats_react", event_type="react_step",
                data={"node_id": node.id, "step": step_idx, "thought": thought,
                      "action": "report_finding", "action_params": finding_payload,
                      "observation": "提交漏洞发现", "success": True,
                      "reward": _finding_reward(finding_payload),
                      "new_facts": [], "vuln_confirmed": True, "duration_ms": 0, "tool_name": ""},
            )
            return ReactResult(
                node_id=node.id,
                status="finding",
                steps=steps,
                reward=_finding_reward(finding_payload),
                finding=finding_payload,
                tool_results=all_tool_results,
                new_facts=all_new_facts,
            )

        # === 执行动作 ===
        observation = await execute_action(action_str, action_params, context, state)

        # === v2: 记录到共享知识库 ===
        # v2/L4-P4a: 传入 task_id, 异常 emit knowledge_record_failed 而非静默
        _sk = getattr(context, 'shared_knowledge', None)
        await _maybe_record_to_knowledge(
            observation, action_str, action_params, node, step_idx,
            shared_knowledge=_sk,
            task_id=getattr(context, 'task_id', ''),
        )

        # === v17: 工具异常检测 ===
        if observation.success and not observation.new_info_gained:
            pass  # 正常执行但无发现
        elif not observation.success:
            consecutive_tool_errors += 1
        else:
            consecutive_tool_errors = 0

        # 连续 2 次工具异常 → 自动回溯, 切换工具
        if consecutive_tool_errors >= 2:
            logger.info("连续 %d 次工具异常，自动回溯", consecutive_tool_errors)
            return ReactResult(node_id=node.id, status="backtrack", steps=steps,
                reward=accumulated_reward, error=f"consecutive_tool_errors={consecutive_tool_errors}")

        # === 计算奖励 ===
        step_reward = compute_reward(observation)
        accumulated_reward += step_reward

        # === 更新状态 ===
        if observation.new_facts:
            state.known_facts.extend(observation.new_facts)
        state.tried_actions.append(f"{action_str}:{json.dumps(action_params, ensure_ascii=False)[:80]}")

        if observation.tool_call:
            state.tool_history.append(ToolCall(
                tool_name=observation.tool_call.get("tool", ""),
                params=observation.tool_call.get("params", {}),
                result=observation.tool_call.get("result", {}),
                success=observation.success,
            ))
            # P0-5: 收集 tool_results
            all_tool_results.append(observation.tool_call)
        # P0-5: 收集 new_facts
        if observation.new_facts:
            all_new_facts.extend(observation.new_facts)

        steps.append(ThoughtStep(
            thought=thought,
            action=action_str,
            action_params=action_params,
            observation=observation.summary,
            reward=step_reward,
        ))

        await emit(
            task_id=context.task_id,
            agent="lats_react",
            event_type="react_step",
            data={
                "node_id": node.id,
                "step": step_idx,
                "thought": thought,
                "action": action_str,
                "action_params": action_params,
                "observation": observation.summary,
                "success": observation.success,
                "reward": round(step_reward, 3),
                "new_facts": observation.new_facts,
                "vuln_confirmed": observation.vuln_confirmed,
                "duration_ms": observation.response_time_ms,
                "tool_name": observation.tool_call.get("tool", "") if observation.tool_call else "",
            },
        )

        # === 检查是否确认漏洞 ===
        if observation.vuln_confirmed:
            # 修复(3.2): 注入 tool_verified 证据标记(供 graph 侧二次校验)
            _finding = dict(observation.finding)
            _finding.setdefault("evidence", {})
            _finding["evidence"] = {**_finding["evidence"], "tool_verified": True}
            return ReactResult(
                node_id=node.id,
                status="finding",
                steps=steps,
                reward=_finding_reward(_finding),
                finding=_finding,
                tool_results=all_tool_results,
                new_facts=all_new_facts,
            )

        # === v17: 跟踪连续无信息步 ===
        step_is_info = observation.new_info_gained
        # v19-fix: 移除 batch_inject 的 no_info 特殊判定 — batch_inject 本身是有效信息收集
        if step_is_info:
            consecutive_no_info = 0
        else:
            consecutive_no_info += 1

        # v19-fix: 连续 5 步无信息 → 自动回溯 (曾为 3, 给 Agent 更多探索空间)
        if consecutive_no_info >= 5:
            logger.info("连续 %d 步无新信息，自动回溯", consecutive_no_info)
            return ReactResult(
                node_id=node.id,
                status="backtrack",
                steps=steps,
                reward=accumulated_reward,
                tool_results=all_tool_results,
                new_facts=all_new_facts,
            )

    # 步数耗尽
    return ReactResult(
        node_id=node.id,
        status="step_limit",
        steps=steps,
        reward=accumulated_reward,
        tool_results=all_tool_results,
        new_facts=all_new_facts,
    )


class ReactExecutorPool:
    """
    ReAct Agent 并发池

    控制同时运行的 ReAct Agent 数量，防止资源耗尽和目标过载。
    """

    def __init__(self, max_concurrent: int = 4):
        self.max_concurrent = max_concurrent
        self.semaphore = asyncio.Semaphore(max_concurrent)
        self.active_count = 0
        self.total_executed = 0

    async def execute_node(
        self,
        node: SearchNode,
        context: ExecutionContext,
        llm: LLMClient,
        max_steps: int = 8,
        steering_directives: list[str] | None = None,
    ) -> ReactResult:
        """在给定节点上执行 ReAct Agent（带并发控制）v2: +steering_directives"""
        async with self.semaphore:
            self.active_count += 1
            try:
                from .search_tree import NodeStatus
                node.status = NodeStatus.EXPLORING

                result = await react_agent_loop(
                    node, context, llm, max_steps,
                    steering_directives=steering_directives,
                )
                self.total_executed += 1

                # 更新节点状态 (v11: step_limit 不立即 exhaust)
                if result.status == "finding":
                    node.status = NodeStatus.CONFIRMED_VULN
                elif result.status in ("exhausted", "backtrack"):
                    node.status = NodeStatus.EXHAUSTED
                elif result.status == "step_limit":
                    node.status = NodeStatus.NEEDS_EXPANSION  # 步数耗尽但可能还有价值
                else:
                    node.status = NodeStatus.NEEDS_EXPANSION

                # 将步骤记录到节点状态
                node.state.reasoning_chain.extend(result.steps)

                return result
            except Exception as e:
                logger.error("ReactExecutorPool 执行异常 [%s]: %s", node.id, str(e))
                return ReactResult(
                    node_id=node.id,
                    status="error",
                    error=str(e),
                )
            finally:
                self.active_count -= 1

    async def execute_batch(
        self,
        nodes: list[SearchNode],
        context: ExecutionContext,
        llm: LLMClient,
        max_steps: int = 8,
        steering_directives: list[str] | None = None,
    ) -> list[ReactResult]:
        """并发执行一批节点 (v2: +steering_directives)"""
        tasks = [
            self.execute_node(node, context, llm, max_steps, steering_directives)
            for node in nodes
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        final_results = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                logger.error("批量执行异常 [%s]: %s", nodes[i].id, str(result))
                final_results.append(ReactResult(
                    node_id=nodes[i].id,
                    status="error",
                    error=str(result),
                ))
            else:
                final_results.append(result)

        return final_results

    def stats(self) -> dict:
        return {
            "active": self.active_count,
            "max_concurrent": self.max_concurrent,
            "total_executed": self.total_executed,
        }
