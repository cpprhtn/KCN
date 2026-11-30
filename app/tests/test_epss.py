from radar import epss


class FakeCur:
    pass


def test_daily_fetches_once_per_day(monkeypatch):
    store = {}
    calls = []
    monkeypatch.setattr(epss.db, "kv_get", lambda cur, k, d=None: store.get(k, d))
    monkeypatch.setattr(epss.db, "kv_set", lambda cur, k, v: store.__setitem__(k, v))

    def fake_fetch(ids, limit=300, timeout=20):
        calls.append(list(ids))
        return {i: (0.5, 0.97) for i in ids}
    monkeypatch.setattr(epss, "fetch", fake_fetch)

    m = epss.daily(FakeCur(), ["CVE-2026-0001", "CVE-2026-0002", "bad"], "2026-11-30")
    assert m == {"CVE-2026-0001": [0.5, 0.97], "CVE-2026-0002": [0.5, 0.97]}
    # same day: only new ids are fetched
    epss.daily(FakeCur(), ["CVE-2026-0001", "CVE-2026-0003"], "2026-11-30")
    assert calls[-1] == ["CVE-2026-0003"]
    # next day: everything again
    epss.daily(FakeCur(), ["CVE-2026-0001"], "2026-12-01")
    assert calls[-1] == ["CVE-2026-0001"]


def test_daily_keeps_old_scores_when_fetch_fails(monkeypatch):
    store = {"epss_cache": {"day": "2026-11-29", "m": {"CVE-2026-0001": [0.1, 0.5]}}}
    monkeypatch.setattr(epss.db, "kv_get", lambda cur, k, d=None: store.get(k, d))
    monkeypatch.setattr(epss.db, "kv_set", lambda cur, k, v: store.__setitem__(k, v))
    monkeypatch.setattr(epss, "fetch", lambda ids, limit=300, timeout=20: {})
    m = epss.daily(FakeCur(), ["CVE-2026-0001"], "2026-11-30")
    assert m == {"CVE-2026-0001": [0.1, 0.5]}
    assert store["epss_cache"]["day"] == "2026-11-29"  # not marked fresh, so the next run fetches again


def test_annotate():
    assert epss.annotate({"id": "CVE-1"}, {"CVE-1": [0.2, 0.9]}) == {"id": "CVE-1", "epss": 0.2, "epssP": 0.9}
    assert epss.annotate({"cve": ""}, {}, "cve") == {"cve": ""}
