from radar.collect import packages


def test_ghsa_pkgs_keeps_ranges():
    adv = {"affected": [
        {"package": {"ecosystem": "npm", "name": "next"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "15.0.0"}, {"fixed": "15.2.3"}]},
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "14.2.25"}]}]},
        {"package": {"ecosystem": "npm", "name": "next"}, "ranges": []},  # duplicate package is dropped
        {"package": {"ecosystem": "PyPI", "name": "agno"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"last_affected": "1.4.2"}]},
                    {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "abc123"}]}]},
    ]}
    pk = packages.ghsa_pkgs(adv)
    assert pk[0] == {"e": "npm", "n": "next", "fix": ["15.2.3", "14.2.25"], "r": [["15.0.0", "15.2.3", None], ["0", "14.2.25", None]]}
    assert pk[1] == {"e": "PyPI", "n": "agno", "fix": [], "r": [["1.0", None, "1.4.2"]]}
    assert len(pk) == 2


def test_mal_item():
    a = {"id": "MAL-2026-1234", "published": "2026-11-20T01:02:03Z", "aliases": ["GHSA-abcd-efgh-ijkl"],
         "affected": [{"package": {"ecosystem": "npm", "name": "reaact"}, "versions": ["1.0.0", "1.0.1"]}]}
    assert packages.mal_item(a) == {"id": "MAL-2026-1234", "e": "npm", "n": "reaact", "pub": "2026-11-20",
                                   "g": "GHSA-abcd-efgh-ijkl", "v": ["1.0.0", "1.0.1"], "k": "typosquat", "t": "react"}
    hijacked = {**a, "summary": "Malicious code in eslint-config-x (npm)", "details": "The maintainer account was compromised.",
                "affected": [{"package": {"ecosystem": "npm", "name": "eslint-config-x"}}]}
    it = packages.mal_item(hijacked)
    assert it["k"] == "compromised" and "s" not in it
    assert packages.mal_item({**a, "withdrawn": "2026-11-21"}) is None
    assert packages.mal_item({**a, "id": "bad"}) is None
