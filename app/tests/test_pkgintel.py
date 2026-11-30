from radar import pkgintel, summary


def test_classify():
    assert pkgintel.classify("npm", "react") == ("compromised", "react")
    assert pkgintel.classify("npm", "reacct") == ("typosquat", "react")
    assert pkgintel.classify("npm", "@evil-scope/axios") == ("typosquat", "axios")
    assert pkgintel.classify("PyPI", "reqeusts") == ("typosquat", "requests")
    assert pkgintel.classify("PyPI", "python_dotenv") == ("other", "")  # same project name on PyPI
    assert pkgintel.classify("npm", "totally-unrelated-thing") == ("other", "")
    assert pkgintel.classify("npm", "x", "account takeover of the maintainer") == ("compromised", "")


def test_family_key_and_marking():
    assert pkgintel.family_key("@abc123/baileys") == "baileys"
    assert pkgintel.family_key("baileys-pro-12") == "baileys"
    items = [{"e": "npm", "n": f"@s{i}/baileys", "k": "typosquat"} for i in range(6)] + [{"e": "npm", "n": "solo", "k": "other"}]
    big = pkgintel.mark_families(items)
    assert big == {("npm", "baileys"): 6}
    assert all(it.get("fam") == "baileys" for it in items[:6]) and "fam" not in items[6]


def test_parse_dev_points():
    raw = ('{"headline":"h","points":[{"level":"watch","title":"t","text":"x","ids":[],"sources":[]}],"actions":[],'
           '"dev_points":[{"title":"Next.js 미들웨어","text":"CVE-2026-0002 와 GHSA-zzzz-zzzz-zzzz 확인","pkgs":["npm:next"],'
           '"ids":["CVE-2026-0002","GHSA-zzzz-zzzz-zzzz"],"fix":"next 15.2.3 이상으로"}, "bad"]}')
    out = summary.parse(raw, {"CVE-2026-0002"})
    dp = out["dev_points"]
    assert len(dp) == 1
    assert dp[0]["ids"] == ["CVE-2026-0002"]
    assert "GHSA-zzzz" not in dp[0]["text"] and "CVE-2026-0002" in dp[0]["text"]
    assert dp[0]["pkgs"] == ["npm:next"]
    assert summary.parse(raw.replace(',"dev_points"', ',"x"'), set())["dev_points"] == []


def test_osv_boilerplate_is_not_a_hijack():
    boiler = ("Malicious code in foo (npm)\n---\n_-= Per source details. Do not edit below this line.=-_\n"
              "Any computer that has this package installed or running should be considered fully compromised. "
              "All secrets and keys stored on that computer should be rotated immediately from a different computer.")
    assert pkgintel.classify("npm", "totally-unrelated-thing", boiler) == ("other", "")
    assert pkgintel.classify("npm", "x", "The maintainer's npm account was compromised and 2.1.0 published")[0] == "compromised"
    assert pkgintel.classify("npm", "x", "versions published with a stolen token after the account was hijacked")[0] == "compromised"
    assert pkgintel.classify("npm", "x3r0day-bunnyhijack-poc", "Malicious code in x3r0day-bunnyhijack-poc (npm)")[0] != "compromised"


def test_malware_behaviour_words_are_not_a_hijack():
    assert pkgintel.classify("npm", "abcxyz", "Steals cookies and performs session hijacking of discord tokens")[0] != "compromised"
    assert pkgintel.classify("npm", "abcxyz", "The npm account of the maintainer was hijacked")[0] == "compromised"
