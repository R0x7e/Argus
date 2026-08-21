"""
signal_detector 模块单元测试

覆盖:
- detect_signals: 各类型信号检测（SQL 报错 / RCE 回显 / XSS 反射 / LFI 文件内容）
- detect_error_signal: 向后兼容的 SQL 错误串入口
- has_promote_signal: 置信度判定
"""

from app.agents.lats.signal_detector import (
    SignalMatch,
    detect_error_signal,
    detect_signals,
    has_promote_signal,
)


class TestDetectSignals:
    """多类型信号检测"""

    def test_sql_error(self):
        """SQL 报错关键词 → confirmed 信号"""
        body = "You have an error in your SQL syntax near '1''"
        assert has_promote_signal(detect_signals(body, "sql_injection"))

    def test_sql_error_evidence(self):
        body = "You have an error in your SQL syntax near '1''"
        matches = detect_signals(body, "sql_injection")
        assert matches[0].confidence == "confirmed"
        assert "sql syntax" in matches[0].evidence

    def test_rce_uid(self):
        """RCE 命令执行回显 → confirmed 信号"""
        body = "uid=33(www-data) gid=33(www-data) groups=33(www-data)"
        assert has_promote_signal(detect_signals(body, "rce"))

    def test_xss_reflection(self):
        """XSS payload 原样反射 → strong 信号"""
        body = '<input value=""><script>alert(1)</script>">'
        payload = "<script>alert(1)</script>"
        assert has_promote_signal(detect_signals(body, "xss", payload_sent=payload))

    def test_lfi_passwd(self):
        """LFI 系统文件内容泄露 → confirmed 信号"""
        body = "root:x:0:0:root:/root:/bin/bash"
        assert has_promote_signal(detect_signals(body, "lfi"))

    def test_ssrf_metadata(self):
        """SSRF 云元数据关键词 → confirmed 信号"""
        body = "ami-id ami-launch-index ami-manifest-path 169.254.169.254"
        assert has_promote_signal(detect_signals(body, "ssrf"))

    def test_no_signal(self):
        """普通页面无信号"""
        assert not detect_signals("<html>normal page</html>", "sql_injection")

    def test_unknown_type(self):
        """框架未声明的类型 → 空列表"""
        assert detect_signals("anything", "unknown_type") == []

    def test_empty_body(self):
        assert detect_signals("", "sql_injection") == []

    def test_short_payload_not_reflected(self):
        """过短 payload 不触发反射判定（防误报）"""
        body = "x=abc"
        assert not detect_signals(body, "xss", payload_sent="abc")


class TestDetectErrorSignal:
    """向后兼容 SQL 错误串入口"""

    def test_sql_error_keyword(self):
        assert detect_error_signal("You have an error in your SQL syntax near '1''")

    def test_case_insensitive(self):
        assert detect_error_signal("MYSQL_FETCH_ARRAY(): Supplied argument")

    def test_no_error(self):
        assert detect_error_signal("normal body") is None

    def test_empty(self):
        assert detect_error_signal("") is None


class TestHasPromoteSignal:
    """promote 置信度判定"""

    def test_weak_only(self):
        assert not has_promote_signal([SignalMatch("xss", "weak", "e")])

    def test_empty_list(self):
        assert not has_promote_signal([])

    def test_confirmed(self):
        assert has_promote_signal([SignalMatch("xss", "confirmed", "e")])

    def test_strong(self):
        assert has_promote_signal([SignalMatch("xss", "strong", "e")])

    def test_mixed(self):
        """含 weak 与 confirmed 混合列表 → True"""
        matches = [
            SignalMatch("xss", "weak", "e1"),
            SignalMatch("rce", "confirmed", "e2"),
        ]
        assert has_promote_signal(matches)


class TestSignalMatchTypeAlias:
    """type 兼容别名（graph.py 诊断事件消费 m.type）"""

    def test_type_alias(self):
        m = SignalMatch("rce", "confirmed", "uid=")
        assert m.type == "rce"
        assert m.vuln_type == "rce"

    def test_type_alias_reflects_update(self):
        m = SignalMatch("rce", "confirmed", "uid=")
        m.vuln_type = "xss"
        assert m.type == "xss"