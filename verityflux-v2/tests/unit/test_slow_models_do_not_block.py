"""A slow model must never freeze the server for everyone else, or start a download mid-request."""
import asyncio
import threading
import time

import httpx
import pytest

from cognitive_firewall.safety_classifier import SafetyClassifier


def test_health_answers_while_a_model_is_busy(monkeypatch):
    import api.v2.main as main

    class Slow:
        def score_input(self, *_):
            time.sleep(1.5)
            raise RuntimeError("the verdict does not matter here")

    monkeypatch.setattr(main, "_get_adversarial_scorer", lambda: Slow())
    monkeypatch.setattr(main, "_demo_rate_check", lambda *_: True)

    async def run():
        transport = httpx.ASGITransport(app=main.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as client:
            busy = asyncio.create_task(client.post("/api/v2/demo/score", json={"input_text": "hello"}))
            await asyncio.sleep(0.2)
            started = time.monotonic()
            response = await client.get("/health")
            took = time.monotonic() - started
            await busy
            return response.status_code, took

    status, took = asyncio.run(run())
    assert status == 200 and took < 1


@pytest.mark.parametrize("setting,local_only", [(None, True), ("false", True), ("true", False)])
def test_no_download_unless_asked(monkeypatch, setting, local_only):
    transformers = pytest.importorskip("transformers")
    pytest.importorskip("torch")
    monkeypatch.delenv("VERITYFLUX_SAFETY_DOWNLOAD", raising=False)
    monkeypatch.delenv("VERITYFLUX_SAFETY_SAGEMAKER_ENDPOINT", raising=False)
    monkeypatch.delenv("VERITYFLUX_SAFETY_ENDPOINT", raising=False)
    if setting:
        monkeypatch.setenv("VERITYFLUX_SAFETY_DOWNLOAD", setting)
    seen = []

    def missing(*_, **options):
        seen.append(options.get("local_files_only"))
        raise OSError("not on this computer")

    monkeypatch.setattr(transformers.AutoTokenizer, "from_pretrained", missing)
    classifier = SafetyClassifier()
    threads = [threading.Thread(target=classifier.classify, args=("hello",)) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert seen == [local_only]  # tried once, however many requests were waiting
