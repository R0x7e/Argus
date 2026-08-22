"""
节点内实时事件发射器

提供 emit() 函数供 LangGraph 节点在执行过程中实时发布事件。
每次调用使用独立的 DB session，事件立即通过 WebSocket 推送给前端。
对于 finding 类关键事件，异常会向上传播以确保数据一致性；
其他类型的事件发布失败不会中断扫描流程。
"""

import asyncio
import logging

logger = logging.getLogger(__name__)

# 关键事件类型：发布失败时应向上传播异常，确保数据一致性
_CRITICAL_EVENT_TYPES = frozenset({
    "finding_confirmed",
    "task_completed",
    "task_failed",
})

# ──── 暂停协调注册表 (修复 4.1) ────
# 历史 bug: agent_runner 创建的 pause_event 从未被图消费, 暂停按钮是空操作;
# 且暂停后任务正常完成时 paused→done 非法转换导致单事务回滚、findings 全丢。
# 现在: agent_runner 将暂停事件注册到此处, 各图节点在入口处
# await ensure_not_paused(task_id) 在节点边界挂起, 恢复后继续执行。
_PAUSE_EVENTS: dict[str, asyncio.Event] = {}


def register_pause_event(task_id: str, event: asyncio.Event) -> None:
    """注册任务的暂停控制事件(由 agent_runner 在启动任务时调用)"""
    _PAUSE_EVENTS[task_id] = event


def unregister_pause_event(task_id: str) -> None:
    """注销任务的暂停控制事件(由 agent_runner 在任务清理时调用)"""
    _PAUSE_EVENTS.pop(task_id, None)


async def ensure_not_paused(task_id: str) -> None:
    """在节点边界检查暂停状态 — 已暂停则挂起直到恢复。

    在图节点入口调用。暂停期间不消耗 LLM/工具预算, 恢复后继续执行。
    """
    ev = _PAUSE_EVENTS.get(task_id)
    if ev is not None and not ev.is_set():
        await ev.wait()


async def emit(
    task_id: str,
    agent: str,
    event_type: str,
    data: dict,
    tags: list[str] | None = None,
) -> None:
    """从 Agent 节点内部实时发布事件

    对于 finding_confirmed 等关键事件，异常会向上传播；
    其他类型的事件发布失败仅记录警告。
    """
    try:
        from app.core.database import async_session_factory
        from app.core.event_bus import event_bus

        async with async_session_factory() as db:
            event_payload = await event_bus.publish(
                db=db,
                task_id=task_id,
                agent=agent,
                event_type=event_type,
                data=data,
                tags=tags,
            )
            await db.commit()
            # 修复(D5-1): commit 成功后才广播 WS — 原实现在 publish 内
            # flush 后即推送, commit 失败时前端看到假事件
            if event_payload:
                await event_bus.broadcast_ws(task_id, event_payload)
    except Exception as e:
        if event_type in _CRITICAL_EVENT_TYPES:
            # 关键事件发布失败，向上传播以确保数据一致性
            logger.error("关键事件发射失败 [%s/%s]: %s", agent, event_type, e)
            raise
        logger.warning("事件发射失败 [%s/%s]: %s", agent, event_type, e)
