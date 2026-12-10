import datetime as dt

from radar.infra_ai import digest, nvd, response, topics

KLEAD = "In the Linux kernel, the following vulnerability has been resolved:\n\n"


def cve(cid, desc, score=None, vector="", kev=False, cwe="", ranges=None, status="Analyzed"):
    c = {"id": cid, "published": "2026-12-08T15:15:00.000", "vulnStatus": status,
         "descriptions": [{"lang": "en", "value": desc}], "references": [{"url": "https://git.kernel.org/x"}]}
    if score is not None:
        c["metrics"] = {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary",
                                           "cvssData": {"baseScore": score, "vectorString": vector}}]}
    if cwe:
        c["weaknesses"] = [{"description": [{"lang": "en", "value": cwe}]}]
    if kev:
        c["cisaExploitAdd"], c["cisaRequiredAction"] = "2026-12-09", "Apply mitigations per vendor instructions."
    if ranges:
        c["configurations"] = [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", **r} for r in ranges]}]}]
    return c


def test_kernel_subsystem_and_topics():
    sub, body = topics.kernel_subsystem(KLEAD + "net/sched: act_mirred: fix UAF\n\nmore text")
    assert sub == "net/sched: act_mirred" and body.startswith("net/sched")
    assert topics.topics_of("Linux kernel", KLEAD + "netfilter: nf_tables: fix overflow") == {"kernel", "network"}
    assert topics.topics_of("Linux kernel", KLEAD + "KVM: x86: fix guest escape") == {"kernel", "virt"}
    assert topics.topics_of("Linux kernel", KLEAD + "libceph: fix NULL deref") == {"kernel", "ceph"}
    assert topics.topics_of("Linux kernel", KLEAD + "drm/amdgpu: fix leak") == {"kernel"}
    assert topics.topics_of("Linux kernel", KLEAD + "can: j1939: fix") == {"kernel"}
    assert topics.topics_of("ceph", "Ceph RGW allows unauthenticated bucket access") == {"ceph"}
    assert topics.topics_of("QEMU", "A flaw in QEMU virtio-gpu lets a guest crash the host") == {"virt"}
    # "Linux kernel" phrase in a non-kernel product does not make it a kernel CVE
    assert topics.topics_of("Linux kernel", "Acme app before 2.0 crashes on hosts with an old linux distribution") == set()


def test_queries_always_include_the_kernel_search():
    assert topics.queries_for(["ceph"]) == ["Linux kernel", "ceph"]
    assert topics.queries_for(["virt", "network"]) == ["Linux kernel", "QEMU", "libvirt", "Xen", "Open vSwitch", "FRRouting"]


def test_nvd_item_reads_score_kev_and_ranges():
    it = nvd.item(cve("CVE-2026-1", KLEAD + "tcp: fix", 7.8, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", kev=True, cwe="CWE-416",
                      ranges=[{"versionStartIncluding": "6.1", "versionEndExcluding": "6.1.115"}, {"versionEndExcluding": "6.6.60"}]))
    assert it["score"] == 7.8 and it["cwe"] == "CWE-416" and it["kev"] and it["published"] == "2026-12-08"
    assert it["ranges"] == ["6.1 ~ <6.1.115", "<6.6.60"]


def test_digest_filters_ranks_and_merges(monkeypatch):
    monkeypatch.setattr(digest.epss, "fetch", lambda ids, limit=300, timeout=20: {"CVE-2026-3": (0.42, 0.99)})
    fetched = {
        "Linux kernel": [
            cve("CVE-2026-1", KLEAD + "drm/i915: fix leak"),                               # kernel only
            cve("CVE-2026-2", KLEAD + "KVM: SVM: fix guest-triggerable host crash"),       # kernel + virt
            cve("CVE-2026-3", KLEAD + "net: bridge: fix remote OOB", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            cve("CVE-2026-9", KLEAD + "ipv6: old", status="Rejected"),
        ],
        "QEMU": [cve("CVE-2026-2", KLEAD + "KVM: SVM: fix guest-triggerable host crash"),
                 cve("CVE-2026-4", "QEMU virtio-net heap overflow from guest", 8.2, "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H")],
    }
    prompt, allowed, stats, items = digest.build(fetched, ["virt", "network"], 7, dt.date(2026, 12, 4), dt.date(2026, 12, 10))
    assert allowed == {"CVE-2026-2", "CVE-2026-3", "CVE-2026-4"}             # drm-only and rejected left out
    assert items[0]["id"] == "CVE-2026-3" and items[0]["epss"] == 0.42        # remote + EPSS first
    assert stats["byTopic"] == {"virt": 2, "network": 1} and stats["remoteNoAuth"] == 1
    assert "## 가상화" in prompt and "커널 서브시스템 net: bridge" in prompt and "EPSS 42.0%" in prompt


def test_digest_empty():
    prompt, allowed, stats, items = digest.build({"Linux kernel": []}, ["ceph"], 3, dt.date(2026, 12, 8), dt.date(2026, 12, 10))
    assert prompt == "" and not allowed and stats["total"] == 0 and items == []


def test_response_drops_unknown_ids_and_topics():
    raw = """<think>x</think>{"headline":"커널 네트워크 원격 버그 주의","overview":"CVE-2026-3 와 CVE-2099-12345 확인",
      "topics":[{"key":"network","risk":"high","summary":"브리지","items":[
         {"id":"CVE-2026-3","title":"브리지 OOB","impact":"원격","action":"커널 업데이트","priority":"P0"},
         {"id":"CVE-2099-12345","title":"가짜","impact":"","action":"","priority":"P0"}]},
        {"key":"ceph","risk":"low","summary":"선택 안 한 주제","items":[]},
        {"key":"storage","risk":"low","summary":"없는 주제","items":[]}],
      "actions":[{"priority":"P1","text":"KVM 호스트 패치 CVE-2099-12345","ids":["CVE-2026-2","CVE-2099-12345"]},
                 {"priority":"P0","text":"브리지 쓰는 호스트 재부팅","ids":["CVE-2026-3"]}],
      "checks":["uname -r 로 커널 버전 확인"],"kernel_plan":"라이브패치 확인"}"""
    out = response.parse(raw, {"CVE-2026-2", "CVE-2026-3"}, ["virt", "network"])
    assert [t["key"] for t in out["topics"]] == ["network"]
    assert [i["id"] for i in out["topics"][0]["items"]] == ["CVE-2026-3"]
    assert "CVE-2099-12345" not in out["overview"] and "CVE-2026-3" in out["overview"]
    assert out["actions"][0]["priority"] == "P0" and out["actions"][1]["ids"] == ["CVE-2026-2"]
    assert "CVE-2099-12345" not in out["actions"][1]["text"]
    assert out["checks"] == ["uname -r 로 커널 버전 확인"] and out["kernelPlan"] == "라이브패치 확인"
