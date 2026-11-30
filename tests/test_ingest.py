"""Large corpora must index in bounded bulk requests."""

from __future__ import annotations

from pipeline.ingest import bulk_index


def test_bulk_index_batches_large_corpora(monkeypatch):
    calls = []

    class Response:
        def __init__(self, payload=None):
            self.payload = payload or {"errors": False}

        def raise_for_status(self):
            return None

        def json(self):
            return self.payload

    def fake_post(url, **kwargs):
        calls.append((url, kwargs))
        return Response()

    monkeypatch.setattr("pipeline.ingest.requests.post", fake_post)

    count = bulk_index("http://es", "lab-windows", [{"n": index} for index in range(7)], batch_size=3)

    assert count == 7
    bulk_calls = [call for call in calls if "_bulk" in call[0]]
    assert len(bulk_calls) == 3
    assert all(call[1]["params"]["refresh"] == "false" for call in bulk_calls)
    assert any("_refresh" in call[0] for call in calls)
