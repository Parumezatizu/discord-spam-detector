"""実API・実ローカルモデルによるバックエンド統合テスト。

OPENCODE_API_KEY があれば Jev Free を、laya がインストールされていれば Local を使う。
両方とも未設定ならスキップされる。

実行: .venv/bin/python -m pytest tests/test_backends_real.py -q -s
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import pytest

from spam_detector.backends import BackendKind, BackendRouter, CircuitBreaker, JevBackend, LocalBackend
from spam_detector.config import load_settings


def _api_key_available() -> bool:
    if os.environ.get("OPENCODE_API_KEY"):
        return True
    try:
        return bool(load_settings().opencode_api_key)
    except Exception:
        return False


def _real_tests_enabled() -> bool:
    """実APIテストは無料枠を消費するため、明示指定時のみ実行する。"""
    return os.environ.get("RUN_REAL_API_TESTS", "").strip().lower() in ("1", "true", "yes", "on")


def _skip_local() -> bool:
    return os.environ.get("SKIP_LOCAL_TEST", "").strip().lower() in ("1", "true", "yes", "on")

DATA = Path(__file__).parent / "data" / "messages.jsonl"


def _load_single_cases() -> list[dict]:
    cases = []
    with open(DATA, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            obj = __import__("json").loads(line)
            if not obj["id"].startswith("cv"):
                cases.append(obj)
    return cases


@pytest.mark.skipif(not (_real_tests_enabled() and _api_key_available()), reason="実APIテストは RUN_REAL_API_TESTS=1 と OPENCODE_API_KEY が必要")
def test_jev_free_backend_real() -> None:
    """Jev Free バックエンドが実APIで動作し、閾値判定できることを確認。"""
    settings = load_settings()
    cases = _load_single_cases()[:10]

    async def _run():
        backend = JevBackend(
            "jev_free", BackendKind.JEV_FREE,
            settings.opencode_api_key,
            endpoint=settings.jev.endpoint, model=settings.jev.model,
            timeout_seconds=settings.jev.timeout_seconds,
        )
        results = []
        try:
            for c in cases:
                d = await backend.classify(c["text"])
                results.append({"id": c["id"], "label": c["label"], "ok": d.ok, "p": d.p_malicious})
        finally:
            await backend.close()
        return results

    results = asyncio.run(_run())
    ok_count = sum(1 for r in results if r["ok"])
    print(f"Jev Free: {ok_count}/{len(results)} 成功")
    assert ok_count >= len(results) * 0.8, "Jev Free の成功率が基準未満"


@pytest.mark.skipif(_skip_local(), reason="ローカルテストスキップ指定")
def test_local_backend_real() -> None:
    """Laya ローカルバックエンドが実モデルで動作し、2値判定できることを確認。"""
    try:
        import laya  # noqa: F401
    except ImportError:
        pytest.skip("laya 未インストール")

    cases = _load_single_cases()[:8]

    async def _run():
        backend = LocalBackend(max_threads=2)
        results = []
        try:
            for c in cases:
                d = await backend.classify(c["text"])
                results.append({"id": c["id"], "label": c["label"], "ok": d.ok, "p": d.p_malicious})
        finally:
            await backend.close()
        return results

    results = asyncio.run(_run())
    ok_count = sum(1 for r in results if r["ok"])
    print(f"Local: {ok_count}/{len(results)} 成功")
    assert ok_count == len(results), "ローカルバックエンドの失敗あり"


def test_router_with_mixed_backends() -> None:
    """Jev Free が利用できない環境で Local にフォールバックすることを確認（モック）。"""
    from spam_detector.backends import BackendDecision

    class FailingJev:
        name = "jev_free"
        kind = BackendKind.JEV_FREE
        breaker = CircuitBreaker(failure_threshold=1)

        async def classify(self, state, question=None):
            return BackendDecision(ok=False, backend=self.name, error="mock_down")

        async def close(self):
            pass

    class MockLocal:
        name = "local"
        kind = BackendKind.LOCAL
        breaker = CircuitBreaker()

        async def classify(self, state, question=None):
            return BackendDecision(ok=True, p_malicious=0.8, category="malicious", backend=self.name)

        async def close(self):
            pass

    router = BackendRouter([FailingJev(), MockLocal()])

    async def _run():
        return await router.classify("テスト")

    d = asyncio.run(_run())
    assert d.ok and d.backend == "local"