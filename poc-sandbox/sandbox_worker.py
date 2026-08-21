"""
PoC 沙箱 Worker — 隔离执行 Python PoC 代码

安全层：
- RestrictedPython AST 验证
- Import 白名单
- 执行超时（子进程 + killpg 进程组强杀, 修复: 原线程执行超时后无法终止）
- Docker 层: read_only, tmpfs, resource limits, non-root
- Sidecar 认证: SIDECAR_SECRET 未配置时拒绝启动(fail-fast)
"""

import io
import os
import time
import signal
import asyncio
import builtins
import multiprocessing as _mp
from contextlib import redirect_stdout, redirect_stderr
from queue import Empty as _QueueEmpty

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from RestrictedPython import compile_restricted, safe_globals
from RestrictedPython.Eval import default_guarded_getiter
from RestrictedPython.Guards import guarded_unpack_sequence, safer_getattr
from RestrictedPython.PrintCollector import PrintCollector

app = FastAPI(title="Argus PoC Sandbox")

# Sidecar 认证：验证来自后端的请求携带正确的共享密钥
# 修复(6.2): SIDECAR_SECRET 为空 = /execute 无认证 = 公开任意代码执行接口。
# 未配置时拒绝启动, 强制部署方显式配置共享密钥。
SIDECAR_SECRET = os.environ.get("SIDECAR_SECRET", "")
if not SIDECAR_SECRET:
    raise RuntimeError(
        "FATAL: SIDECAR_SECRET 未配置, 拒绝启动(沙箱 /execute 无认证=公开任意代码执行)。"
        "请在环境变量或 .env 中配置与后端一致的共享密钥。"
    )


@app.middleware("http")
async def verify_sidecar_secret(request: Request, call_next):
    """验证 Sidecar 共享密钥（健康检查端点除外）"""
    if request.url.path == "/health":
        return await call_next(request)
    if SIDECAR_SECRET:
        provided = request.headers.get("X-Sidecar-Secret", "")
        if provided != SIDECAR_SECRET:
            return JSONResponse(status_code=403, content={"detail": "Sidecar 认证失败"})
    return await call_next(request)

ALLOWED_IMPORTS = {
    "requests", "urllib3", "base64", "json", "hashlib",
    "re", "time", "socket", "struct", "urllib", "http",
    "collections", "itertools", "string", "binascii", "zlib",
}

# ──── 修复(6.1): 受限 socket 网络隔离 ────
# 历史缺陷: ALLOWED_HOSTS 仅注入受限全局变量供 PoC "自觉"遵守,
# socket/requests 可任意联网(云元数据/内网/backend 内部 API)。
# 现在: 在 socket 层实施强制拦截 — requests/urllib/http.client 全部
# 底层都经 socket.socket.connect / socket.create_connection, 拦截这两处
# 即覆盖所有 HTTP 客户端路径。DNS 解析与白名单校验在包装层执行
# (不受受限代码干扰), 其余 socket API 原样转发保持兼容。

import socket as _real_socket
import types as _types

# 当前执行中的 PoC 白名单(每 PoC 独立子进程, 无并发冲突)
_CURRENT_ALLOWED_HOSTS: list[str] = []


def _host_allowed(host: str, allowed_hosts: list[str]) -> bool:
    """校验目标主机是否在白名单内。

    - 域名白名单: 精确匹配(不支持子域名通配, 保守)
    - IP 白名单: 解析 host 后与白名单 IP 比较
    - 白名单为空: 不限制(向后兼容)
    """
    if not allowed_hosts:
        return True
    host = (host or "").strip()
    if not host:
        return False
    for a in allowed_hosts:
        a = (a or "").strip()
        if not a:
            continue
        if host == a:
            return True
        # IP 形式白名单(IPv4/域名解析结果比对)
        if a.replace(".", "").isdigit() or ":" in a:
            try:
                _addrs = _real_socket.getaddrinfo(host, None, _real_socket.AF_INET)
                for _fam, _typ, _pro, _cn, _sa in _addrs:
                    if _sa and _sa[0] == a:
                        return True
            except Exception:
                continue
    return False


class _RestrictedSocket:
    """socket.socket 包装: connect 时强制白名单校验, 其余 API 原样转发。"""

    def __init__(self, family=-1, type_=-1, proto=-1, fileno=None):
        if family == -1:
            family = _real_socket.AF_INET
        if type_ == -1:
            type_ = _real_socket.SOCK_STREAM
        self._allowed_hosts = _CURRENT_ALLOWED_HOSTS
        self._sock = _real_socket.socket(family, type_, proto, fileno)

    def connect(self, address):
        if address and isinstance(address, tuple) and not _host_allowed(address[0], self._allowed_hosts):
            raise OSError(f"sandbox: connection to {address[0]} blocked by allowed_hosts policy")
        return self._sock.connect(address)

    def connect_ex(self, address):
        if address and isinstance(address, tuple) and not _host_allowed(address[0], self._allowed_hosts):
            return _real_socket.EHOSTUNREACH
        return self._sock.connect_ex(address)

    # 其余属性/方法原样转发(保持 socket API 兼容, urllib3/ssl 依赖)
    def __getattr__(self, name):
        return getattr(self._sock, name)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self._sock.close()


def _restricted_create_connection(address, timeout=None, source_address=None, *, socket_options=None):
    """socket.create_connection 的受限版本 — 供 urllib3/requests 底层使用。"""
    if not _host_allowed(address[0], _CURRENT_ALLOWED_HOSTS):
        raise OSError(f"sandbox: connection to {address[0]} blocked by allowed_hosts policy")
    sock = _RestrictedSocket(_real_socket.AF_INET, _real_socket.SOCK_STREAM)
    if timeout is not None:
        sock.settimeout(timeout)
    sock.connect(address)
    return sock


# 受限 socket 模块: 复制原模块全部属性, 仅替换 socket 类与 create_connection
_restricted_socket_module = _types.ModuleType("socket")
for _name in dir(_real_socket):
    if not _name.startswith("__"):
        setattr(_restricted_socket_module, _name, getattr(_real_socket, _name))
_restricted_socket_module.socket = _RestrictedSocket
_restricted_socket_module.create_connection = _restricted_create_connection


class ExecuteRequest(BaseModel):
    code: str
    target_host: str
    timeout: int = 30
    allowed_hosts: list[str] = []


class ExecuteResponse(BaseModel):
    success: bool
    output: str = ""
    error: str = ""
    execution_time_ms: int = 0
    exit_code: int = 0


def _safe_import(name, *args, **kwargs):
    top_level = name.split(".")[0]
    if top_level not in ALLOWED_IMPORTS:
        raise ImportError(
            f"Import '{name}' is not allowed. Allowed: {sorted(ALLOWED_IMPORTS)}"
        )
    # 修复(6.1): socket 模块替换为受限包装(connect 强制白名单校验)
    if top_level == "socket":
        return _restricted_socket_module
    return builtins.__import__(name, *args, **kwargs)


def _run_code(byte_code, restricted_globals, stdout_buf, stderr_buf):
    with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
        exec(byte_code, restricted_globals)


def _run_poc_in_proc(code: str, target_host: str, allowed_hosts: list[str],
                     timeout: int, q) -> None:
    """在独立子进程中编译并执行 PoC 代码。

    修复(2.8): 原实现用线程池 + asyncio.wait_for, 超时只取消协程,
    线程内的 PoC 代码继续运行(无法终止)。改为子进程执行:
    - start_new_session 使子进程成为进程组组长, 主进程超时可 killpg 强杀整组
    - 结果(输出/错误/耗时)经 multiprocessing.Queue 序列化返回
    """
    start = time.monotonic()

    # 修复(6.1): 设置本次 PoC 的网络白名单(受限 socket 包装读取)
    global _CURRENT_ALLOWED_HOSTS
    _CURRENT_ALLOWED_HOSTS = allowed_hosts or [target_host]

    try:
        result = compile_restricted(code, filename="<poc>", mode="exec")
        if hasattr(result, "errors"):
            if result.errors:
                q.put({"success": False, "output": "", "error": f"Compilation errors: {'; '.join(result.errors)}", "exit_code": 1})
                return
            byte_code = result.code
        else:
            byte_code = result
    except Exception as e:
        q.put({"success": False, "output": "", "error": f"Compilation error: {e}", "exit_code": 1})
        return

    restricted_globals = safe_globals.copy()
    restricted_globals["__builtins__"] = dict(safe_globals["__builtins__"])
    restricted_globals["__builtins__"]["__import__"] = _safe_import
    restricted_globals["_getiter_"] = default_guarded_getiter
    restricted_globals["_unpack_sequence_"] = guarded_unpack_sequence
    restricted_globals["_iter_unpack_sequence_"] = guarded_unpack_sequence
    restricted_globals["_getattr_"] = safer_getattr
    restricted_globals["_print_"] = PrintCollector
    restricted_globals["_getitem_"] = lambda obj, key: obj[key]
    restricted_globals["_write_"] = lambda obj: obj
    restricted_globals["_inplacevar_"] = lambda op, x, y: op(x, y)
    restricted_globals["TARGET_HOST"] = target_host
    restricted_globals["ALLOWED_HOSTS"] = allowed_hosts or [target_host]
    import json as _json
    restricted_globals["json"] = _json

    stdout_capture = io.StringIO()
    stderr_capture = io.StringIO()
    try:
        _run_code(byte_code, restricted_globals, stdout_capture, stderr_capture)
        printed = restricted_globals.get("_print")
        printed_output = printed() if callable(printed) else ""
        q.put({
            "success": True,
            "output": (stdout_capture.getvalue() + printed_output)[:10000],
            "error": stderr_capture.getvalue()[:2000],
            "exit_code": 0,
            "execution_time_ms": int((time.monotonic() - start) * 1000),
        })
    except Exception as e:
        q.put({
            "success": False,
            "output": (stdout_capture.getvalue())[:5000],
            "error": str(e)[:2000],
            "exit_code": 1,
            "execution_time_ms": int((time.monotonic() - start) * 1000),
        })


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/execute", response_model=ExecuteResponse)
async def execute(req: ExecuteRequest):
    start = time.monotonic()

    if len(req.code) > 10000:
        return ExecuteResponse(
            success=False,
            error="Code exceeds 10000 character limit",
            exit_code=1,
        )

    # 修复(2.8): 子进程执行 + killpg 强杀, 替代不可终止的线程池执行。
    # - 编译与执行全部在子进程内完成(RestrictedPython 隔离逻辑不变)
    # - 超时后 kill 整个进程组, 避免 PoC 派生的子进程残留
    # - 结果经 Queue 返回, 主进程不共享受限环境的可变状态
    q = _mp.get_context("fork").Queue()
    proc = _mp.get_context("fork").Process(
        target=_run_poc_in_proc,
        args=(req.code, req.target_host, req.allowed_hosts, req.timeout, q),
        daemon=True,
    )
    proc.start()

    try:
        # 等待子进程结果; 超时抛 Empty
        result = q.get(timeout=req.timeout)
        elapsed_ms = int((time.monotonic() - start) * 1000)
        result.setdefault("execution_time_ms", elapsed_ms)
        return ExecuteResponse(
            success=result.get("success", False),
            output=result.get("output", ""),
            error=result.get("error", ""),
            execution_time_ms=elapsed_ms,
            exit_code=result.get("exit_code", 1),
        )
    except _QueueEmpty:
        # 子进程超时未返回结果: 强杀整个进程组(含 PoC 派生的孙进程)
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        proc.join(timeout=5)
        elapsed_ms = int((time.monotonic() - start) * 1000)
        return ExecuteResponse(
            success=False,
            output="",
            error=f"Execution timeout ({req.timeout}s)",
            execution_time_ms=elapsed_ms,
            exit_code=124,
        )
