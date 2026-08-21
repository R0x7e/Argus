"""
path_semantics 模块单元测试

覆盖:
- infer_vuln_from_path: RCE 路径推断 / 配置路径约束 / 兜底行为
- is_config_path: 版本控制目录 / 配置文件识别
- infer_vuln_from_param: 参数名到漏洞类型的推断
"""

from app.agents.lats.path_semantics import (
    infer_vuln_from_param,
    infer_vuln_from_path,
    is_config_path,
)


class TestInferVulnFromPath:
    """路径 → 漏洞类型推断"""

    def test_rce_path(self):
        """R2 回归: /vul/rce/rce_ping.php 必须能推断出 rce"""
        assert "rce" in infer_vuln_from_path("/vul/rce/rce_ping.php")

    def test_sqli_path(self):
        assert "sql_injection" in infer_vuln_from_path("/sqli.php")

    def test_config_path_only_info(self):
        """配置路径仅允许 info_disclosure"""
        assert infer_vuln_from_path("/.git/HEAD") == ["info_disclosure"]

    def test_env_path_only_info(self):
        assert infer_vuln_from_path("/.env") == ["info_disclosure"]

    def test_upload_path(self):
        assert "file_upload" in infer_vuln_from_path("/unsafeupload.php")

    def test_fallback(self):
        """无关键字命中 → 保守兜底类型"""
        assert infer_vuln_from_path("/index") == ["info_disclosure", "auth_bypass"]

    def test_empty_path(self):
        """空路径不抛异常，返回兜底类型"""
        assert infer_vuln_from_path("") == ["info_disclosure", "auth_bypass"]

    def test_case_insensitive(self):
        assert "sql_injection" in infer_vuln_from_path("/SQLi.php")


class TestIsConfigPath:
    """配置路径识别"""

    def test_git_dir(self):
        assert is_config_path("/foo/.git/config")

    def test_git_no_slash(self):
        """L1-fix: '.git' 后无斜杠也应命中（'foo.php/.git' 场景）"""
        assert is_config_path("/foo.php/.git")

    def test_env_file(self):
        assert is_config_path("/.env")

    def test_backup_dir(self):
        assert is_config_path("/backup/db.sql")

    def test_normal_page(self):
        assert not is_config_path("/rce_ping.php")


class TestInferVulnFromParam:
    """参数名 → 漏洞类型推断"""

    def test_cmd_param(self):
        assert "rce" in infer_vuln_from_param("cmd")

    def test_id_param(self):
        assert "sql_injection" in infer_vuln_from_param("id")

    def test_url_param(self):
        assert "ssrf" in infer_vuln_from_param("url")

    def test_file_param(self):
        assert "lfi" in infer_vuln_from_param("file")

    def test_compound_param(self):
        """复合参数名子串匹配: user_id 应命中 idor"""
        assert "idor" in infer_vuln_from_param("user_id")

    def test_empty(self):
        assert infer_vuln_from_param("") == []

    def test_whitespace(self):
        assert infer_vuln_from_param("  ") == []