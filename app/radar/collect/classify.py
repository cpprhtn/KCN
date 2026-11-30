"""Tags put on KEV/CVE items: widely used product (major), edge device, severity band, "hot"."""
import re

MAJOR_MIN_SCORE = 7.0     # for widely used products, keep High (7.0+) as well as Critical
# Products widely used in Korean companies and homes. Matched against the CNA vendor (or assigner) name.
MAJOR = [("Synology", r"synology"), ("QNAP", r"qnap"), ("ASUSTOR", r"asustor"), ("ipTIME", r"iptime|efm networks"),
         ("Microsoft", r"^microsoft"), ("Google", r"^google|chrome"), ("Apple", r"^apple"), ("Samsung", r"samsung"),
         ("Mozilla", r"mozilla"), ("Adobe", r"^adobe"), ("Oracle", r"^oracle"), ("Fortinet", r"fortinet"),
         ("Ivanti", r"ivanti"), ("Cisco", r"^cisco"), ("Palo Alto Networks", r"palo ?alto"), ("SonicWall", r"sonicwall"),
         ("Citrix", r"citrix"), ("F5", r"^f5"), ("Juniper", r"juniper"), ("Check Point", r"check ?point"),
         ("VMware", r"vmware|broadcom"), ("Atlassian", r"atlassian"), ("GitLab", r"gitlab"), ("Jenkins", r"jenkins"),
         ("Apache", r"apache software"), ("PHP", r"^php( group)?$"), ("Node.js", r"^node\.?js"), ("nginx", r"nginx"),
         ("OpenSSL", r"openssl"), ("OpenSSH", r"openssh|openbsd"), ("Zoom", r"^zoom"), ("Docker", r"^docker"),
         ("Kubernetes", r"kubernetes"), ("Red Hat", r"red ?hat"), ("SAP", r"^sap\b|^sap se"), ("Hancom", r"hancom|한글과컴퓨터"),
         ("AhnLab", r"ahnlab"), ("TP-Link", r"tp-?link"), ("D-Link", r"d-?link"), ("Zyxel", r"zyxel"),
         ("Hikvision", r"hikvision"), ("Dahua", r"dahua"), ("HPE", r"hewlett|^hpe|aruba"), ("Dell", r"^dell"),
         ("Lenovo", r"lenovo"), ("Veeam", r"veeam"), ("Progress", r"progress software"), ("ConnectWise", r"connectwise"),
         ("BeyondTrust", r"beyondtrust"), ("Grafana", r"grafana"), ("Elastic", r"^elastic"), ("Veritas", r"veritas"),
         ("WinRAR", r"rarlab|win\.?rar"), ("7-Zip", r"7-?zip"), ("Notepad++", r"notepad\+\+"), ("Kakao", r"kakao"), ("Naver", r"naver"),
         # developer / small-service stack
         ("Next.js", r"vercel|next\.?js"), ("Django", r"django"), ("Laravel", r"laravel"), ("WordPress", r"^wordpress"), ("Automattic", r"automattic"),
         ("Ruby on Rails", r"rubyonrails|ruby on rails"), ("Spring", r"^spring|pivotal"), ("Redis", r"^redis"), ("PostgreSQL", r"postgresql"),
         ("MariaDB", r"mariadb"), ("MongoDB", r"mongodb"), ("Express", r"expressjs"), ("Python", r"^python( software foundation)?$"),
         ("Go", r"^golang$|^go$"), ("Rust", r"rust-lang"), ("Supabase", r"supabase"), ("Traefik", r"traefik"), ("Caddy", r"caddy"),
         ("Prometheus", r"prometheus"), ("Nextcloud", r"nextcloud"), ("Gitea", r"gitea|forgejo"), ("n8n", r"^n8n"),
         ("Strapi", r"strapi"), ("HashiCorp", r"hashicorp"), ("Cloudflare", r"cloudflare"), ("Amazon", r"^amazon|^aws"),
         ("LangChain", r"langchain"), ("Ollama", r"ollama"), ("Hugging Face", r"hugging ?face")]
MAJOR_RE = [(n, re.compile(rx, re.I)) for n, rx in MAJOR]

EDGE_VENDORS = re.compile(r"\b(fortinet|ivanti|pulse secure|citrix|palo alto|sonicwall|juniper|f5|check point|zyxel|d-link|tp-link|totolink|netgear|draytek|sophos|watchguard|barracuda|array networks|sangfor|tenda|ruijie|four-faith|digiever|arista|versa|cyberoam|mikrotik)\b", re.I)
EDGE_PRODUCTS = re.compile(r"(vpn|firewall|gateway|router|fortios|fortigate|fortiweb|fortimanager|fortiproxy|pan-os|globalprotect|netscaler|connect secure|policy secure|big-ip|sonicos|\bsma\b|junos|\basa\b|adaptive security|firepower|secure firewall|ios xe|sd-wan|velocloud|expressway|edge router)", re.I)


def major_of(vendor, assigner=""):
    # The CNA (assigner) only counts when the record names no vendor: GitLab, Red Hat and others assign CVEs for other people's products.
    v = (vendor or "").strip()
    use_assigner = v.lower() in ("", "n/a", "unknown")
    for n, rx in MAJOR_RE:
        if rx.search(v) or (use_assigner and rx.search(assigner or "")):
            return n
    return ""


def is_edge(vendor, product):
    return bool(EDGE_VENDORS.search(vendor or "") or EDGE_PRODUCTS.search(product or ""))


def sev_band(s):
    if s is None:
        return "none"
    return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low" if s > 0 else "none"


def is_remote_noauth(c):
    """Network-reachable, no privileges, no user interaction (AV:N/PR:N/UI:N)."""
    return c.get("av") == "N" and c.get("pr") == "N" and c.get("ui") in ("N", None)


def is_exploited(c):
    """PoC public or exploitation seen (SSVC), PoC included."""
    return c.get("exploitation") in ("poc", "public poc", "active")


def is_hot(c):
    return is_remote_noauth(c) and bool(c.get("kev") or is_exploited(c))
