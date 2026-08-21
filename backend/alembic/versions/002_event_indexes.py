"""事件表表达式索引 + 保留策略工具说明

Revision ID: 002
Revises: 001
Create Date: 2026-08-22

修复(LD5): steps.py 按 events.data->>'node_id' 过滤无索引,
事件表随任务量无限增长。
- 为 events.data->>'node_id' 增加表达式索引(查询提速)
- 保留策略由 event_service.cleanup_events(days) 工具函数按需调用
  (不自动执行, 避免误删审计数据)
"""

from typing import Sequence, Union

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

# 版本标识
revision: str = "002"
down_revision: Union[str, None] = "001"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """创建 events.data 的 node_id 表达式索引(查询提速)"""
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_events_data_node_id "
        "ON events ((data->>'node_id'))"
    )


def downgrade() -> None:
    """回滚: 删除表达式索引"""
    op.execute("DROP INDEX IF EXISTS ix_events_data_node_id")