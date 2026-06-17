import tempfile
from pathlib import Path

import pytest

from codesentinel.fix.cache import FixCache
from codesentinel.models.finding import Category, Confidence, Finding, Severity


class TestFixCache:
    @pytest.fixture
    def cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = FixCache(Path(tmp))
            yield c
            c.close()

    @pytest.fixture
    def finding(self):
        return Finding(
            title="SQL Injection",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            file="test.py",
            line=5,
            description="test",
            evidence="test",
            fix="use parameterized query",
            category=Category.SECURITY,
            cwe="CWE-89",
        )

    def test_set_and_get_exact(self, cache, finding):
        code_lines = ["a = 1", "b = 2", "c = 3", "d = 4", "e = 5", "cursor.execute(f'SELECT * FROM users WHERE id = {x}')", "f = 6", "g = 7"]
        cache.set(finding, code_lines, "fixed_code()", provider="test")
        result = cache.get(finding, code_lines, provider="test")
        assert result == "fixed_code()"

    def test_get_returns_none_on_miss(self, cache, finding):
        code_lines = ["x = 1"]
        result = cache.get(finding, code_lines, provider="test")
        assert result is None

    def test_fuzzy_match_different_var_names(self, cache, finding):
        code_lines_a = ["def handler():", "    user_data = request.GET.get('id')", "    query = f'SELECT * FROM users WHERE id = {user_data}'", "    cursor.execute(query)"]
        cache.set(finding, code_lines_a, "safe_query()", provider="test")

        code_lines_b = ["def handler():", "    inp = request.GET.get('id')", "    q = f'SELECT * FROM users WHERE id = {inp}'", "    cursor.execute(q)"]
        result = cache.get(finding, code_lines_b, provider="test")
        assert result == "safe_query()"

    def test_stats(self, cache, finding):
        code_lines = ["a = 1", "cursor.execute(f'SELECT * FROM users WHERE id = {x}')", "b = 2"]
        assert cache.stats() == {"hits": 0, "misses": 0}
        cache.get(finding, code_lines)
        assert cache.stats() == {"hits": 0, "misses": 1}
        cache.set(finding, code_lines, "fix()")
        cache.get(finding, code_lines)
        assert cache.stats()["hits"] == 1

    def test_normalize_code(self, cache):
        normalized = cache._normalize_code('user_input = request.GET.get("id")')
        assert "V" in normalized
        assert "S" in normalized

    def test_exact_key_consistency(self, cache, finding):
        code_lines = ["line1", "line2", "line3", "line4", "line5"]
        key1 = cache._exact_key(finding, code_lines)
        key2 = cache._exact_key(finding, code_lines)
        assert key1 == key2

    def test_fuzzy_key_consistency(self, cache, finding):
        code_lines = ["def foo():", "    user_input = request.GET.get('id')", "    cursor.execute(f'SELECT * FROM users WHERE id = {user_input}')"]
        key1 = cache._fuzzy_key(finding, code_lines)
        key2 = cache._fuzzy_key(finding, code_lines)
        assert key1 == key2

    def test_close(self, cache):
        cache.close()

    def test_set_overwrites_existing(self, cache, finding):
        code_lines = ["cursor.execute(f'SELECT * FROM users WHERE id = {x}')"]
        cache.set(finding, code_lines, "fix_v1()")
        cache.set(finding, code_lines, "fix_v2()")
        result = cache.get(finding, code_lines)
        assert result == "fix_v2()"
