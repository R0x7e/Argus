"""
事件总线 - 统一管理事件的持久化和实时分发

将 Agent 事件同时写入 PostgreSQL、发布到 NATS 消息总线，
并广播给已连接的 WebSocket 客户端。
"""

import json
import uuid
from datetime import datetime, timezone
from typing import Callable, Optional

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.event import Event

logger = structlog.get_logger()


class EventBus:
    """
    事件总线：将 Agent 事件同时写入数据库和发布到 NATS，
    并广播给已连接的 WebSocket 客户端。
    """

    def __init__(self) -> None:
        # task_id -> 回调函数列表，用于向 WebSocket 客户端推送事件
        self._ws_clients: dict[str, list[Callable]] = {}
        # NATS 客户端（在 lifespan 中注入）
        self._nats_client = None

    def set_nats(self, nats_client) -> None:
        """注入 NATS 客户端实例（在应用启动时调用）"""
        self._nats_client = nats_client

    async def publish(
        self,
        db: AsyncSession,
        task_id: str,
        agent: str,
        event_type: str,
        data: dict,
        tags: Optional[list[str]] = None,
        confidence: Optional[float] = None,
        cost: Optional[dict] = None,
    ) -> str:
        """
        发布事件：
        1. 写入 PostgreSQL（持久化）
        2. 发布到 NATS（供其他服务消费）
        3. 广播到该任务的所有 WebSocket 客户端（实时推送）

        Args:
            db: 异步数据库会话
            task_id: 关联任务 ID
            agent: 产生事件的 Agent 名称
            event_type: 事件类型（如 log, error, vuln_found 等）
            data: 事件数据（JSON 格式）
            tags: 事件标签列表
            confidence: 置信度（0.0 ~ 1.0）
            cost: 成本信息（token 用量、API 费用等）

        Returns:
            新创建的事件 ID
        """
        event_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)

        # 1. 持久化到数据库
        event = Event(
            id=event_id,
            task_id=task_id,
            agent=agent,
            type=event_type,
            timestamp=now,
            data=data,
            tags=tags or [],
            confidence=confidence,
            cost=cost,
        )
        db.add(event)
        await db.flush()

        # 2. 构造事件载荷（用于 NATS 发布和 WebSocket 广播）
        event_payload = {
            "id": event_id,
            "task_id": task_id,
            "agent": agent,
            "type": event_type,
            "timestamp": now.isoformat(),
            "data": data,
            "tags": tags or [],
        }

        # 发布到 NATS JetStream (修复D5: 受 NATS_ENABLED 配置控制, 失败仅警告)
        if self._nats_client and getattr(self, "nats_enabled", True):
            try:
                js = self._nats_client.jetstream()
                await js.publish(
                    f"events.{task_id}",
                    json.dumps(event_payload).encode(),
                )
            except Exception as e:
                # NATS 发布失败不阻塞主流程，仅记录警告
                logger.warning("nats_publish_failed", error=str(e), task_id=task_id)

        # 修复(D5-1): WS 广播从 publish 移除 — 原实现 flush 后即广播,
        # 调用方 commit 失败时前端收到"已确认"事件但数据未落库(假推送)。
        # 广播由调用方在 commit 成功后显式调用 broadcast_ws。

        return event_payload

    def subscribe_ws(self, task_id: str, callback: Callable) -> None:
        """
        注册 WebSocket 回调

        当指定任务产生新事件时，通过回调通知客户端。

        Args:
            task_id: 要订阅的任务 ID
            callback: 异步回调函数，接收事件字典
        """
        if task_id not in self._ws_clients:
            self._ws_clients[task_id] = []
        self._ws_clients[task_id].append(callback)
        logger.debug("ws_client_subscribed", task_id=task_id,
                     client_count=len(self._ws_clients[task_id]))

    def unsubscribe_ws(self, task_id: str, callback: Callable) -> None:
        """
        注销 WebSocket 回调

        客户端断开连接时清除对应回调。

        Args:
            task_id: 要取消订阅的任务 ID
            callback: 之前注册的回调函数
        """
        if task_id in self._ws_clients:
            self._ws_clients[task_id] = [
                cb for cb in self._ws_clients[task_id] if cb != callback
            ]
            # 如果没有订阅者了，清理空列表
            if not self._ws_clients[task_id]:
                del self._ws_clients[task_id]

    async def broadcast_ws(self, task_id: str, event: dict) -> None:
        """修复(D5-1): 公开广播入口 — 由事件调用方在 commit 成功后调用,
        保证"事件已落库"才推送到前端(WS 推送与数据一致性)。"""
        await self._broadcast_ws(task_id, event)

    async def _broadcast_ws(self, task_id: str, event: dict) -> None:
        """
        向所有订阅该任务的 WebSocket 客户端广播事件

        修复(D3): 1s 超时隔离 — 原实现顺序 await, 慢客户端/半开连接会让
        emit() 卡在 send 上拖死整个 Agent 主循环; 超时/异常的连接自动剔除。
        单个客户端发送失败不影响其他客户端。
        """
        import asyncio as _asyncio_ws
        callbacks = list(self._ws_clients.get(task_id, []))
        for cb in callbacks:
            try:
                await _asyncio_ws.wait_for(cb(event), timeout=1.0)
            except _asyncio_ws.TimeoutError:
                logger.warning("ws_broadcast_timeout, 剔除慢连接", task_id=task_id)
                self.unsubscribe_ws(task_id, cb)
            except Exception as e:
                logger.warning("ws_broadcast_failed, 剔除坏连接", error=str(e), task_id=task_id)
                self.unsubscribe_ws(task_id, cb)


# 全局单例（整个应用共享一个事件总线实例）
event_bus = EventBus()
