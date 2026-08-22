"""
Agent 运行器 - 管理 Agent 任务的异步执行生命周期

负责在后台 asyncio Task 中执行 LangGraph 图，
并管理任务的启动、暂停、恢复和终止。
"""

import asyncio
import uuid as uuid_mod
from datetime import datetime, timezone
from typing import Optional

import structlog
from sqlalchemy.ext.asyncio import async_sessionmaker

logger = structlog.get_logger()


def _get_global_llm_client():
    """修复(D6-2): 获取 LATS 全局 LLM 单例(可能未初始化, 返回 None)"""
    try:
        from app.agents.lats import graph as _lats_graph
        return getattr(_lats_graph, "_llm_client", None)
    except Exception:
        return None


def _sanitize_for_db(obj):
    """递归清洗对象中的非 UTF-8 字符串，防止 PostgreSQL UntranslatableCharacterError"""
    if isinstance(obj, str):
        return obj.encode('utf-8', errors='replace').decode('utf-8')
    elif isinstance(obj, dict):
        return {str(k): _sanitize_for_db(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [_sanitize_for_db(i) for i in obj]
    return obj


class AgentRunner:
    """
    Agent 运行器：在后台 asyncio Task 中执行 LangGraph 图。

    负责：
    - 启动 Agent 执行（创建后台 asyncio.Task）
    - 管理暂停/恢复（通过 asyncio.Event 在节点边界控制）
    - 管理终止（通过 Task 取消机制）
    - 将 Agent 产出的事件持久化到数据库
    - 将漏洞发现写入 findings 表
    """

    def __init__(self, session_factory: async_sessionmaker) -> None:
        """
        初始化 Agent 运行器

        Args:
            session_factory: 异步数据库会话工厂，用于在后台任务中创建独立会话
        """
        # task_id -> asyncio.Task，跟踪运行中的后台任务
        self._tasks: dict[str, asyncio.Task] = {}
        # task_id -> asyncio.Event，用于暂停/恢复控制
        self._pause_events: dict[str, asyncio.Event] = {}
        self._session_factory = session_factory
        # v2: 跟踪活跃任务的 LATSState (供 WebSocket 用户干预)
        self._active_states: dict[str, dict] = {}

    async def start_task(
        self,
        task_id: str,
        task_config: dict,
        max_iterations: int = 8,
        mode: str = "lats",
    ) -> None:
        """
        启动漏洞挖掘任务

        创建后台 asyncio.Task 执行 LangGraph 图。
        如果任务已在运行，则跳过。

        Args:
            task_id: 任务 ID
            task_config: 任务配置（目标 URL、范围等）
            max_iterations: 最大迭代次数
            mode: 执行模式 - "lats" (LATS+ReAct 搜索架构) 或 "pipeline" (旧版固定管线)
        """
        # v6: 从 task_config 深层兜底读取 max_iterations
        # 修复(LD2): 兜底读取改为"仅当 API 未提供(<=0)时"读任务配置 —
        # 原逻辑在 max_iterations<=8 时用 config 覆盖 API 显式传入值,
        # 用户设 5 会被 config 里的值覆盖, 语义混乱。
        if not max_iterations or max_iterations <= 0:
            nested = task_config.get("config", {}).get("max_iterations", 0)
            if nested > max_iterations:
                max_iterations = nested
            flat = int(task_config.get("max_iterations", 0))
            if flat > max_iterations:
                max_iterations = flat

        if task_id in self._tasks:
            logger.warning("task_already_running", task_id=task_id)
            return

        # 创建暂停控制事件（初始为 set 状态，表示未暂停）
        pause_event = asyncio.Event()
        pause_event.set()
        self._pause_events[task_id] = pause_event
        # 修复(4.1): 注册到 emit 模块的暂停协调注册表, 图节点边界据此挂起
        from app.agents.emit import register_pause_event
        register_pause_event(task_id, pause_event)

        # 修复(4.2): 注册 finding 即时落库 sink — 图内确认漏洞立即持久化,
        # 中途失败/超时/终止不再丢失已确认漏洞
        from app.agents.lats.graph import register_finding_sink
        register_finding_sink(task_id, self._make_finding_sink(task_id))

        # 修复(LD6): AgentExecution 启动记录 — 原表只有失败同步无创建逻辑
        # (死功能)。启动时插入 running 记录, 失败同步逻辑按 status=running
        # 更新保持兼容。记录失败不阻塞任务启动。
        try:
            from app.models.agent_execution import AgentExecution
            _exec_task_uuid = uuid_mod.UUID(task_id) if isinstance(task_id, str) else task_id
            async with self._session_factory() as db:
                db.add(AgentExecution(
                    task_id=_exec_task_uuid,
                    agent="lats",
                    status="running",
                    started_at=datetime.now(timezone.utc),
                ))
                await db.commit()
        except Exception as _ae:
            logger.warning("agent_execution_create_failed", task_id=task_id, error=str(_ae))

        # 创建后台任务
        task = asyncio.create_task(
            self._run_graph(task_id, task_config, max_iterations, pause_event, mode),
            name=f"argus-task-{task_id}",
        )
        self._tasks[task_id] = task

        logger.info("agent_task_started", task_id=task_id, max_iterations=max_iterations, mode=mode)

    async def pause_task(self, task_id: str) -> None:
        """
        暂停任务（在下一个 Agent 节点边界生效）

        通过清除 asyncio.Event 使图执行在节点间等待。
        """
        if task_id in self._pause_events:
            self._pause_events[task_id].clear()
            logger.info("agent_task_paused", task_id=task_id)

    async def resume_task(self, task_id: str) -> None:
        """
        恢复已暂停的任务

        通过设置 asyncio.Event 使暂停的图执行继续。
        """
        if task_id in self._pause_events:
            self._pause_events[task_id].set()
            logger.info("agent_task_resumed", task_id=task_id)

    async def terminate_task(self, task_id: str) -> None:
        """
        终止任务

        通过取消 asyncio.Task 强制中断图执行。
        修复(4.3): 不再立即 _cleanup — 清理统一由 _run_graph 的 finally
        完成(cancel 处理 + unregister), 避免快速重启任务时旧任务注销
        新任务的专属 LLM 客户端/暂停事件。
        """
        if task_id in self._tasks:
            self._tasks[task_id].cancel()
            logger.info("agent_task_terminated", task_id=task_id)

    def is_running(self, task_id: str) -> bool:
        """
        检查任务是否在运行

        Returns:
            True 表示任务存在且未完成
        """
        task = self._tasks.get(task_id)
        return task is not None and not task.done()

    async def _run_graph(
        self,
        task_id: str,
        task_config: dict,
        max_iterations: int,
        pause_event: asyncio.Event,
        mode: str = "lats",
    ) -> None:
        """
        执行 LangGraph 图的核心逻辑。

        整体流程：
        1. 构建图和初始状态（根据 mode 选择 LATS 或旧版管线）
        2. 发射任务开始事件
        3. 执行图（ainvoke）
        4. 持久化事件和漏洞发现
        5. 更新任务状态为完成

        异常处理：
        - CancelledError: 任务被终止，更新状态为 terminated
        - 其他异常: 任务失败，更新状态为 failed 并记录错误事件
        """
        from app.core.event_bus import event_bus
        from app.services.finding_service import FindingService
        from app.services.task_service import TaskService

        # 为当前任务创建独立的 LLM 客户端实例，避免并发任务间状态污染
        from app.agents.llm import LLMClient
        from app.agents.token_budget import TokenBudget
        from app.config import get_settings

        # 将 str task_id 转换为 uuid.UUID，供 TaskService 数据库操作使用
        task_uuid = uuid_mod.UUID(task_id) if isinstance(task_id, str) else task_id

        # 防御性修复: import 与初始化全部移入 try 块。
        # 历史 bug: `from app.agents.lats.graph import ...` 原在 try 块之外,
        # 一旦 import 链抛异常(如缺失模块), 异常逃逸所有 except 分支,
        # asyncio 后台任务静默消亡, 任务状态永远停留在 running 且无任何事件。
        try:
            from app.agents.lats.graph import register_task_llm_client, unregister_task_llm_client

            # 修复(D6-2): 任务启动前刷新全局 LLM 单例 — 运行中修改供应商配置后,
            # 新任务立即使用最新配置(首次快照缓存问题)。
            try:
                _global_llm = _get_global_llm_client()
                if _global_llm is not None:
                    await _global_llm.reload_provider_config()
            except Exception:
                pass

            # 修复(D2): Token 预算从任务配置读取(缺省 500_000), 用户可配置
            # 任务级预算 — 原实现 500k 硬编码与任务配置无联动。
            _budget = int(
                task_config.get("token_budget")
                or task_config.get("config", {}).get("token_budget")
                or 500_000
            )
            task_llm = LLMClient()
            task_llm.token_budget = TokenBudget(task_id=task_id, total_budget=_budget)
            register_task_llm_client(task_id, task_llm)

            # 根据 mode 构建不同的图和初始状态
            if mode == "lats":
                from app.agents.lats.graph import build_lats_graph, create_lats_initial_state
                graph = build_lats_graph()
                # v4-fix: 确保 max_iterations 正确传递, 默认不低于 10
                # 修复(LD2): 尊重用户配置的 max_iterations — 原实现 max(配置,10) 强制放大,
                # 用户设 2 实际跑 10 轮(时间/预算与预期严重不符)。
                # 仅当未配置(<=0)时使用默认 15。
                effective_max = max_iterations if max_iterations and max_iterations > 0 else 15
                logger.info("lats_graph_start", task_id=task_id, max_iterations=max_iterations,
                            effective_max=effective_max, task_config_keys=list(task_config.keys())[:10])
                initial_state = create_lats_initial_state(task_id, task_config, max_cycles=effective_max)
            else:
                from app.agents.graph import build_vuln_hunt_graph, create_initial_state
                graph = build_vuln_hunt_graph()
                initial_state = create_initial_state(task_id, task_config, max_iterations)

            # 发射任务开始事件
            async with self._session_factory() as db:
                await event_bus.publish(
                    db=db,
                    task_id=task_id,
                    agent="system",
                    event_type="log",
                    data={"content": "任务开始执行", "phase": "starting"},
                )
                await db.commit()

            # 执行 LangGraph 图（带全局超时保护）
            # v2: 将初始状态注册到活跃状态表 (供 WebSocket 用户干预)
            self._active_states[task_id] = initial_state
            task_timeout = get_settings().TASK_TIMEOUT_SECONDS
            result = await asyncio.wait_for(
                graph.ainvoke(initial_state),
                timeout=task_timeout,
            )

            # 处理执行结果：持久化漏洞发现和报告
            # 修复(4.1): 事务分离 — 事务1: findings/reports 落库;
            # 事务2: 状态转换+完成事件。状态转换异常(如非法迁移)不再
            # 连带回滚已确认的漏洞数据。
            bb = result.get("blackboard")
            findings_count = len(bb.findings) if bb else 0
            # 修复(LD3): 统计落库失败数 — 原实现失败仅记日志后任务仍标记
            # done, 失败不可见。失败数写入 progress 与完成事件。
            persist_failures = 0
            async with self._session_factory() as db:
                # 保存漏洞发现到 findings 表
                if bb and bb.findings:
                    finding_svc = FindingService(db)
                    for f in bb.findings:
                        try:
                            h_id = getattr(f, "hypothesis_id", None)
                            # v4-fix: 清洗二进制数据防止 DB 编码错误
                            safe_description = _sanitize_for_db(str(getattr(f, "description", "")))[:5000]
                            safe_payload = _sanitize_for_db(str(getattr(f, "payload", "")))[:2000]
                            safe_steps = _sanitize_for_db(getattr(f, "reproduction_steps", []))
                            safe_evidence = _sanitize_for_db(getattr(f, "evidence", {}))
                            # 修复(4.2): 图内 sink 已即时落库, 兜底按 hypothesis_id 幂等查重
                            if h_id:
                                from sqlalchemy import select
                                from app.models.finding import Finding
                                existed = await db.execute(
                                    select(Finding.id).where(
                                        Finding.task_id == task_uuid,
                                        Finding.hypothesis_id == uuid_mod.UUID(h_id) if isinstance(h_id, str) else Finding.hypothesis_id == h_id,
                                    )
                                )
                                if existed.scalar_one_or_none():
                                    logger.info("finding_sink_already_persisted", task_id=task_id, hypothesis_id=h_id)
                                    continue
                            await finding_svc.create_finding(
                                task_id=task_uuid,
                                hypothesis_id=uuid_mod.UUID(h_id) if h_id else None,
                                type=getattr(f, "type", "unknown"),
                                severity=getattr(f, "severity", "info"),
                                title=_sanitize_for_db(str(getattr(f, "title", "未命名发现")))[:500],
                                description=safe_description,
                                trigger_path=_sanitize_for_db(getattr(f, "trigger_path", [])),
                                payload=safe_payload,
                                reproduction_steps=safe_steps,
                                evidence=safe_evidence,
                                # 修复(LD4): 已验证漏洞落库状态为 verified(前端可见)
                                verified=bool(getattr(f, "verified", False))
                                or bool((getattr(f, "evidence", {}) or {}).get("tool_verified")),
                            )
                        except Exception as e:
                            persist_failures += 1  # 修复(LD3): 失败计数
                            logger.error("finding_persist_failed", task_id=task_id, error=str(e))

                # 保存报告
                if bb and bb.reports:
                    from app.services.report_service import ReportService
                    report_svc = ReportService(db)
                    for report in bb.reports:
                        await report_svc.create_report(
                            task_id=task_id,
                            content=_sanitize_for_db(str(report.get("content", "")))[:100000],
                            format=report.get("format", "markdown"),
                            findings_count=report.get("findings_count", 0),
                            severity_distribution=_sanitize_for_db(report.get("severity_distribution", {})),
                        )

                await db.commit()
                # 事务1 提交: findings/reports 已落库(独立于状态转换)

            # 修复(4.1): 事务2 — 状态转换 + 完成事件, 独立会话提交。
            # 状态转换失败(异常)不影响已落库的漏洞数据。
            async with self._session_factory() as db:
                task_svc = TaskService(db)
                await task_svc.transition_status(task_uuid, "done")
                task_obj = await task_svc.get_task(task_uuid)
                iterations = result.get("iteration_count", 0) or result.get("current_cycle", 0)
                task_obj.progress = {
                    **(task_obj.progress or {}),
                    "findings_count": findings_count,
                    "iterations": iterations,
                    "mode": mode,
                    # 修复(LD3): 落库失败数可见
                    "persist_failures": persist_failures,
                }

                # 发射任务完成事件
                # 修复(D5-3): 事件类型用 emit 声明的 task_completed(原为 log)
                _done_payload = await event_bus.publish(
                    db=db,
                    task_id=task_id,
                    agent="system",
                    event_type="task_completed",
                    data={
                        "content": "任务执行完成",
                        "findings_count": findings_count,
                        "iterations": iterations,
                        "mode": mode,
                        "persist_failures": persist_failures,
                    },
                )
                await db.commit()
                # 修复(D5-1): commit 成功后广播
                if _done_payload:
                    await event_bus.broadcast_ws(task_id, _done_payload)

            logger.info(
                "agent_task_completed",
                task_id=task_id,
                findings=findings_count,
            )

        except asyncio.CancelledError:
            # 任务被外部终止
            logger.info("agent_task_cancelled", task_id=task_id)
            async with self._session_factory() as db:
                task_svc = TaskService(db)
                await task_svc.transition_status(
                    task_uuid,
                    "terminated",
                    error_info={
                        "error_type": "CancelledError",
                        "message": "任务被用户手动终止",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    },
                )
                await db.commit()
            # 同步 Agent 执行状态
            await self._sync_agent_executions_on_failure(task_id, "任务被终止")

        except asyncio.TimeoutError:
            # 任务执行超时
            logger.error("agent_task_timeout", task_id=task_id, timeout=task_timeout)
            async with self._session_factory() as db:
                task_svc = TaskService(db)
                try:
                    await task_svc.transition_status(
                        task_uuid,
                        "failed",
                        error_info={
                            "error_type": "TimeoutError",
                            "message": f"任务执行超时 ({task_timeout}s)，已自动终止",
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                        },
                    )
                    _fail_payload = await event_bus.publish(
                        db=db,
                        task_id=task_id,
                        agent="system",
                        event_type="task_failed",
                        data={"content": f"任务执行超时 ({task_timeout}s)，已自动终止"},
                    )
                    await db.commit()
                    # 修复(D5-1): commit 成功后广播
                    if _fail_payload:
                        await event_bus.broadcast_ws(task_id, _fail_payload)
                except Exception:
                    logger.error("failed_to_update_task_status", task_id=task_id)
            # 同步 Agent 执行状态
            await self._sync_agent_executions_on_failure(task_id, f"任务执行超时 ({task_timeout}s)")

        except Exception as e:
            # 任务执行失败
            logger.error("agent_task_failed", task_id=task_id, error=str(e))
            async with self._session_factory() as db:
                task_svc = TaskService(db)
                try:
                    await task_svc.transition_status(
                        task_uuid,
                        "failed",
                        error_info={
                            "error_type": type(e).__name__,
                            "message": str(e)[:500],
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                        },
                    )
                    _fail_payload2 = await event_bus.publish(
                        db=db,
                        task_id=task_id,
                        agent="system",
                        event_type="task_failed",
                        data={"content": f"任务执行失败: {str(e)}"},
                    )
                    await db.commit()
                    # 修复(D5-1): commit 成功后广播
                    if _fail_payload2:
                        await event_bus.broadcast_ws(task_id, _fail_payload2)
                except Exception:
                    # 状态更新失败也不抛异常，避免掩盖原始错误
                    logger.error("failed_to_update_task_status", task_id=task_id)
            # 同步 Agent 执行状态
            await self._sync_agent_executions_on_failure(task_id, f"任务执行失败: {str(e)[:200]}")

        finally:
            # 清理内存中的任务引用
            self._cleanup(task_id)
            # 清理任务专属的 LLM 客户端实例
            unregister_task_llm_client(task_id)

    def _cleanup(self, task_id: str) -> None:
        """
        清理任务资源

        从内存映射中移除任务、暂停事件和活跃状态的引用。
        """
        self._tasks.pop(task_id, None)
        self._pause_events.pop(task_id, None)
        self._active_states.pop(task_id, None)  # v2
        # 修复(4.1/4.2): 注销暂停事件注册与 finding sink
        try:
            from app.agents.emit import unregister_pause_event
            unregister_pause_event(task_id)
            from app.agents.lats.graph import unregister_finding_sink
            unregister_finding_sink(task_id)
        except Exception:
            pass

    def _make_finding_sink(self, task_id: str):
        """修复(4.2): 构造 finding 即时落库 sink(闭包绑定 task_id)。

        图内确认漏洞时由 graph 模块回调, 使用独立 DB session 立即持久化,
        不等待整图结束 — 中途失败/超时/终止时已确认漏洞不丢失。
        """
        task_uuid = uuid_mod.UUID(task_id) if isinstance(task_id, str) else task_id

        async def _sink(finding) -> None:
            try:
                # 延迟导入(模块级导入会与 _run_graph 内的局部导入重复,
                # 且避免循环依赖)
                from app.services.finding_service import FindingService
                async with self._session_factory() as db:
                    finding_svc = FindingService(db)
                    safe_description = _sanitize_for_db(str(getattr(finding, "description", "")))[:5000]
                    safe_payload = _sanitize_for_db(str(getattr(finding, "payload", "")))[:2000]
                    safe_steps = _sanitize_for_db(getattr(finding, "reproduction_steps", []))
                    safe_evidence = _sanitize_for_db(getattr(finding, "evidence", {}))
                    # 防御: hypothesis_id 须为合法 UUID, 非法时降级为 None
                    _h_id = getattr(finding, "hypothesis_id", None)
                    _h_uuid = None
                    if _h_id:
                        try:
                            _h_uuid = uuid_mod.UUID(str(_h_id))
                        except (ValueError, TypeError):
                            _h_uuid = None
                    await finding_svc.create_finding(
                        task_id=task_uuid,
                        hypothesis_id=_h_uuid,
                        type=getattr(finding, "type", "unknown"),
                        severity=getattr(finding, "severity", "info"),
                        title=_sanitize_for_db(str(getattr(finding, "title", "未命名发现")))[:500],
                        description=safe_description,
                        trigger_path=_sanitize_for_db(getattr(finding, "trigger_path", [])),
                        payload=safe_payload,
                        reproduction_steps=safe_steps,
                        evidence=safe_evidence,
                        # 修复(LD4): 已验证漏洞落库状态为 verified(前端可见)
                        verified=bool(getattr(finding, "verified", False))
                        or bool((getattr(finding, "evidence", {}) or {}).get("tool_verified")),
                    )
                    await db.commit()
                    logger.info("finding_sink_persisted", task_id=task_id,
                                type=getattr(finding, "type", "unknown"))
            except Exception as e:
                logger.error("finding_sink_failed", task_id=task_id, error=str(e))

        return _sink

    async def _sync_agent_executions_on_failure(
        self, task_id: str, failure_reason: str
    ) -> None:
        """
        任务失败/终止时，将所有关联的 Agent 执行记录状态更新为 failed/terminated

        解决任务状态与 Agent 状态不一致的问题。
        """
        from sqlalchemy import update
        from app.models.agent_execution import AgentExecution

        try:
            async with self._session_factory() as db:
                # 将所有该任务下仍在 "running" 状态的 Agent 执行记录更新为失败
                stmt = (
                    update(AgentExecution)
                    .where(
                        AgentExecution.task_id == task_id,
                        AgentExecution.status == "running",
                    )
                    .values(
                        status="failed",
                        completed_at=datetime.now(timezone.utc),
                        summary=failure_reason,
                    )
                )
                await db.execute(stmt)
                await db.commit()
                logger.info(
                    "agent_executions_synced_on_failure",
                    task_id=task_id,
                    reason=failure_reason,
                )
        except Exception as e:
            logger.error(
                "failed_to_sync_agent_executions",
                task_id=task_id,
                error=str(e),
            )


# 全局单例占位（在 main.py lifespan 中用实际的 session_factory 初始化）
agent_runner: Optional[AgentRunner] = None
