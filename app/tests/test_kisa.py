import os

from radar import kisa
from radar.collect import kisa_notices

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "kisa_view.html")


def norm(title):
    return kisa_notices.kisa_norm({"title": title, "date": "2026-11-07", "url": "view.do?nttId=1"})


def test_vendor_from_title():
    assert norm("OpenSSH 보안 업데이트 권고")["vendor"] == "OpenSSH"
    assert norm("지란지교소프트 제품 보안 조치 권고")["vendor"] == "지란지교소프트"
    assert norm("SonicWall 제품 보안 업데이트 권고")["kind"] == "update"
    n = norm("Synology NAS 대상 랜섬웨어 공격 주의 권고")
    assert n["vendor"] == "Synology" and n["kind"] == "notice"


def test_parse_detail():
    d = kisa.parse_detail(open(FIX, encoding="utf-8").read())
    assert d["cves"] == ["CVE-2026-123158"]
    assert d["body"].startswith("□ 개요")
    assert "| CVE-2026-123158 | OpenSSH (musl 기반 리눅스) | 10.6p1 이하 | 10.6p2 |" in d["body"]
    assert "| 취약점 | 제품명 | 영향받는 버전 | 해결 버전 |\n| CVE-2026-123158 |" in d["body"]  # rows stay together
    assert kisa.parse_detail("<html>no body</html>") is None


def test_add_body_merges_cves_and_vendor():
    k = norm("Debian 및 Ubuntu 패키지 매니저 APT 보안 업데이트 권고")
    k["vendor"] = ""
    kisa_notices.kisa_add_body(k, {"body": "□ 개요\no Debian은 APT 취약점(CVE-2026-1111)을 해결한 업데이트 발표", "cves": ["CVE-2026-1111"]})
    assert k["cves"] == ["CVE-2026-1111"] and k["vendor"] == "Debian"
