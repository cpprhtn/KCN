// 인프라 분석: KEV·고위험 CVE·제품 업데이트를 인프라 계층(경계 장비, 가상화, 서버 OS …)으로 나누고,
// 계층별 위협 지표, 패치 우선순위(SLA), 공격 유형, 공개→악용 속도를 계산합니다. React 없음.
import { daysAgo, fixText, isPoc, isRce } from "./util.js";

const rx = (s) => new RegExp(s, "i");

// Order matters: the first layer whose pattern matches "vendor | product | name" wins.
// "경계 장비" reuses the server's edge flag so this page agrees with the rest of KCN.
export const LAYERS = [
  {
    key: "edge", today: "장비 설정 백업과 비교, 관리자 계정·로컬 사용자 목록 확인", label: "경계·네트워크 장비", short: "경계",
    re: rx("\\b(vpn|firewall|gateway|router|switch|wireless lan controller|wlc|load balancer|big-ip|netscaler|fortios|fortigate|fortiweb|fortiproxy|fortimanager|pan-os|globalprotect|sonicos|junos|ios xe|nx-os|asa|sd-wan|access point)\\b"),
    harden: [
      "관리 인터페이스(웹 GUI·SSH·SNMP)를 인터넷에서 차단하고 관리망·점프 호스트로만 허용",
      "VPN 포털은 MFA 필수, 로컬 계정·기본 계정 비활성화",
      "패치 직후에도 설정 백업·관리자 계정·예약 작업·웹셸 흔적을 점검(재부팅으로 지워지지 않는 백도어 사례 다수)",
      "장비 로그를 외부 SIEM으로 전송해 장비가 장악돼도 기록이 남게",
    ],
  },
  {
    key: "mft", today: "최근 대량 다운로드·신규 계정·임시 폴더 낯선 파일 확인", label: "파일 전송(MFT)·원격 접속 포털", short: "MFT",
    re: rx("\\b(moveit|goanywhere|crushftp|cleo|vltrader|lexicom|wing ftp|serv-u|filezilla server|kiteworks|accellion|file transfer|sftp gateway|sharefile)\\b"),
    harden: [
      "외부 공개가 꼭 필요한지 재검토, 필요하면 허용 IP·WAF 뒤로",
      "대량 다운로드·신규 관리자 계정·임시 폴더의 낯선 파일(.aspx·.jsp)을 확인",
      "보관 파일을 줄이고 민감 파일은 암호화(데이터 탈취형 랜섬웨어의 주 표적)",
    ],
  },
  {
    key: "virt", today: "vCenter·ESXi 로그인 기록, 새로 생긴 VM·스냅샷·SSH 활성화 여부 확인", label: "가상화·컨테이너·클라우드", short: "가상화",
    re: rx("\\b(vmware|esxi|vcenter|vsphere|hyper-v|proxmox|xen|xenserver|citrix hypervisor|nutanix|kubernetes|k8s|docker|containerd|runc|cri-o|openshift|rancher|openstack|qemu|kvm|virtualbox|helm|ingress-nginx|istio)\\b"),
    harden: [
      "vCenter·ESXi·하이퍼바이저 관리망을 업무망과 분리, 인터넷 노출 금지",
      "ESXi는 쓰지 않는 SLP·SSH 서비스 중지, lockdown 모드 검토",
      "컨테이너 탈출 취약점은 노드 커널·런타임까지 함께 업데이트, 특권(privileged) 컨테이너 점검",
      "하이퍼바이저 장악은 전 VM 암호화로 이어지므로 백업을 가상화 관리 도메인과 분리",
    ],
  },
  {
    key: "mgmt", today: "콘솔의 최근 세션·원격 명령 실행 이력 확인", label: "원격관리·모니터링(RMM·BMC)", short: "원격관리",
    re: rx("\\b(screenconnect|connectwise|beyondtrust|remote support|privileged remote access|kaseya|n-able|solarwinds|orion|serv-u|zabbix|nagios|grafana|prometheus|whatsup gold|manageengine|endpoint manager|epmm|mobileiron|sccm|configuration manager|intune|teamviewer|anydesk|ilo|idrac|ipmi|bmc|megarac|supermicro|ansible|saltstack|puppet|pandora fms|centreon|cacti|librenms|observium)\\b"),
    harden: [
      "RMM·원격지원 도구는 전사 장악 통로가 되므로 콘솔을 내부망·VPN 뒤로",
      "BMC(iLO·iDRAC·IPMI)는 전용 관리 VLAN, 기본 비밀번호 교체",
      "에이전트 배포·스크립트 실행 권한을 가진 계정 최소화, 실행 이력 감사",
    ],
  },
  {
    key: "idp", today: "관리자 그룹 변경·비정상 티켓 발급·새 연동 앱 확인", label: "인증·디렉터리·접근관리", short: "인증",
    re: rx("\\b(active directory|kerberos|ntlm|netlogon|ldap|adfs|okta|keycloak|single sign-on|sso|identity|cyberark|radius|duo|entra|azure ad|ping identity|freeipa|samba|vault|authentication manager|pulse policy|ise|identity services engine)\\b"),
    harden: [
      "도메인 컨트롤러·IdP는 Tier 0 자산: 관리 계정 분리, 일반 서버에서 로그인 금지",
      "패치 후 krbtgt·서비스 계정 비밀번호 교체 필요 여부 확인",
      "비정상 티켓 발급·관리자 그룹 변경·새 연동 앱 등록을 모니터링",
    ],
  },
  {
    key: "mail", today: "웹 루트 신규 파일(.aspx·.jsp)과 웹 콘솔 비정상 POST 로그 확인", label: "메일·협업 서버", short: "메일·협업",
    re: rx("\\b(exchange|zimbra|sharepoint|confluence|jira|roundcube|postfix|exim|sendmail|mdaemon|smtp|owa|outlook web|mattermost|rocket\\.chat|nextcloud|owncloud|smartermail|openfire)\\b"),
    harden: [
      "OWA·ECP·Confluence 등 웹 콘솔 경로를 WAF로 보호하고 관리 경로는 내부에서만",
      "웹 루트에 새로 생긴 파일(.aspx·.jsp·.php) 확인, IIS·톰캣 로그에서 비정상 POST 검색",
      "온프레미스 유지가 꼭 필요한지 검토(EOL 버전은 패치가 나오지 않음)",
    ],
  },
  {
    key: "backup", today: "백업 작업 삭제·보존 정책 변경 이력과 불변 사본 상태 확인", label: "백업·스토리지·NAS", short: "백업·스토리지",
    re: rx("\\b(veeam|veritas|backup exec|netbackup|commvault|arcserve|nakivo|rubrik|cohesity|netapp|ontap|synology|diskstation|qnap|qts|asustor|truenas|nas|storage|powerscale|isilon|storeonce|minio|ceph)\\b"),
    harden: [
      "백업 서버는 도메인에서 분리하거나 별도 계정 체계, 불변(immutable)·오프라인 사본 확보",
      "랜섬웨어 조직이 백업부터 지우므로 백업 콘솔 접근 기록을 매일 확인",
      "NAS는 외부 공유(QuickConnect·myQNAPcloud·UPnP) 끄기",
    ],
  },
  {
    key: "cicd", today: "최근 파이프라인·자격 증명(토큰·키) 변경 이력 확인", label: "CI/CD·개발 인프라", short: "CI/CD",
    re: rx("\\b(jenkins|gitlab|github enterprise|teamcity|bamboo|artifactory|nexus|harbor|argo ?cd|gitea|forgejo|sonarqube|terraform|hashicorp|buildkit|gogs)\\b"),
    harden: [
      "CI 서버는 저장소·클라우드 키를 모두 쥐므로 외부 노출 금지, SSO 강제",
      "패치 후 CI 비밀(토큰·키) 교체와 최근 파이프라인 변경 이력 검토",
      "러너(agent)는 작업마다 새로 만들고 특권 실행 최소화",
    ],
  },
  {
    key: "db", today: "DB·캐시 포트 외부 노출과 신규 계정 확인", label: "데이터베이스·캐시·메시징", short: "DB",
    re: rx("\\b(mysql|mariadb|postgres|postgresql|oracle database|database server|sql server|mssql|mongodb|redis|elasticsearch|opensearch|cassandra|couchdb|influxdb|clickhouse|memcached|db2|kafka|rabbitmq|activemq|zookeeper)\\b"),
    harden: [
      "DB·캐시·브로커 포트(3306·5432·6379·9200·61616 등)가 외부에 열려 있지 않은지 스캔",
      "기본 인증 없는 설정(Redis·Elasticsearch·MongoDB) 확인, 바인드 주소 제한",
      "애플리케이션 계정 권한 최소화(OS 명령 실행 기능 비활성화)",
    ],
  },
  {
    key: "web", today: "웹셸, WAS 하위에서 실행된 셸·다운로드 프로세스 확인", label: "웹서버·미들웨어(WAS)", short: "웹·WAS",
    re: rx("\\b(apache http|http server|httpd|tomcat|nginx|iis|weblogic|websphere|jboss|wildfly|struts|spring|log4j|jetty|php|openssl|haproxy|traefik|envoy|caddy|lighttpd|coldfusion|liferay|netweaver|e-business suite|peoplesoft|fusion middleware|sap)\\b"),
    harden: [
      "인터넷 노출 웹서버는 WAF 가상 패치로 시간 벌기, 관리 콘솔(/manager, /console)은 차단",
      "라이브러리형(Log4j·Struts·OpenSSL)은 서버 패키지와 앱 내장 사본을 모두 찾아야 함",
      "WAS 실행 계정을 비특권 계정으로, 웹 루트 쓰기 권한 제거",
    ],
  },
  {
    key: "os", today: "패치 미적용 서버 수와 재부팅 대기 서버 확인", label: "서버 OS·커널·원격접속", short: "OS",
    re: rx("\\b(windows|win32k|clfs|ntfs|smb|smbv3|rdp|remote desktop|print spooler|hyper-v|linux kernel|kernel|openssh|sudo|glibc|polkit|systemd|red hat enterprise linux|rhel|ubuntu|debian|suse|centos|rocky|almalinux|freebsd|aix|solaris)\\b"),
    harden: [
      "월간 정기 패치(Windows 둘째 주 화요일 다음 날, 리눅스 배포판 보안 공지)를 표준 주기로",
      "권한 상승(LPE)은 단독으론 낮아 보여도 초기 침투 뒤 연쇄로 쓰이므로 KEV면 즉시",
      "RDP·SMB·SSH는 인터넷 직접 노출 금지, 접근 IP 제한",
    ],
  },
];
const BY_KEY = Object.fromEntries(LAYERS.map((l) => [l.key, l]));
export const layerOf = (k) => BY_KEY[k] || null;

const hay = (it) => [it.vendor, it.product, it.name, ...(it.products || [])].filter((x) => x && x !== "n/a").join(" | ");

// "edge" | "virt" | … | "" (not infrastructure: browsers, office apps, phones, plugins …)
export function classify(it) {
  if (it.edge) return "edge";
  const h = hay(it);
  if (!h) return "";
  for (const l of LAYERS) if (l.re.test(h)) return l.key;
  return "";
}

// ---------- exploitation state and patch priority
export const exploitState = (it, kind) =>
  kind === "kev" || it.kev ? "kev" : it.exploitation === "active" ? "active" : isPoc(it) ? "poc" : "none";

const EPSS_HIGH = 0.1;

// Infra patch SLA: P0 24시간, P1 72시간, P2 7일, P3 정기(30일). Returns {p, why:[...]}.
export function priority(it, kind, layer) {
  const ex = exploitState(it, kind), rce = isRce(it), edge = layer === "edge" || it.edge;
  const exploited = ex === "kev" || ex === "active";
  const why = [];
  if (ex === "kev") why.push("KEV 실제 악용");
  else if (ex === "active") why.push("SSVC 악용 확인");
  else if (ex === "poc") why.push("PoC 공개");
  if (rce) why.push("인증 없이 원격");
  if (edge) why.push("경계 장비");
  if (it.ransomware === "Known") why.push("랜섬웨어");
  if (it.automatable === "yes") why.push("자동화 가능");
  if (it.epss != null && it.epss >= EPSS_HIGH) why.push("EPSS " + Math.round(it.epss * 100) + "%");

  let p = 3;
  if (exploited && (edge || rce || it.ransomware === "Known" || layer === "mft" || layer === "mgmt" || layer === "virt")) p = 0;
  else if (exploited || (ex === "poc" && (rce || edge)) || (edge && rce && it.score >= 9)) p = 1;
  else if ((rce && (it.automatable === "yes" || (it.epss != null && it.epss >= EPSS_HIGH) || ex === "poc")) || (it.av === "N" && it.score >= 9.5)) p = 2;
  return { p, why };
}
export const SLA = [
  { p: 0, label: "P0 · 24시간", desc: "악용 중 + 외부 노출 계층(경계·MFT·원격관리·가상화) 또는 인증 없는 원격·랜섬웨어" },
  { p: 1, label: "P1 · 72시간", desc: "그 밖의 실제 악용, 또는 PoC 공개 + 원격/경계" },
  { p: 2, label: "P2 · 7일", desc: "인증 없는 원격 + 자동화·높은 EPSS·PoC, 또는 네트워크 9.5점 이상" },
  { p: 3, label: "P3 · 정기 패치", desc: "다음 정기 패치 주기(30일 안)" },
];

// ---------- attack type from CWE
const CWE_CLASS = [
  ["인증 우회·접근 제어", ["CWE-287", "CWE-306", "CWE-288", "CWE-290", "CWE-305", "CWE-862", "CWE-863", "CWE-284", "CWE-639", "CWE-269", "CWE-276", "CWE-732", "CWE-798", "CWE-347", "CWE-345"]],
  ["명령·코드 실행(삽입·역직렬화·업로드)", ["CWE-78", "CWE-77", "CWE-94", "CWE-502", "CWE-1336", "CWE-917", "CWE-434", "CWE-74", "CWE-89", "CWE-15"]],
  ["메모리 손상", ["CWE-787", "CWE-125", "CWE-416", "CWE-122", "CWE-121", "CWE-120", "CWE-119", "CWE-843", "CWE-190", "CWE-476", "CWE-415", "CWE-362"]],
  ["경로 조작·파일 접근", ["CWE-22", "CWE-23", "CWE-59", "CWE-73", "CWE-427"]],
  ["SSRF·정보 노출", ["CWE-918", "CWE-200", "CWE-611", "CWE-668", "CWE-532"]],
];
export function attackClass(it) {
  const cwes = it.cwes || (it.cwe ? [it.cwe] : []);
  for (const c of cwes) for (const [label, list] of CWE_CLASS) if (list.includes(c)) return label;
  return cwes.length ? "기타" : "(미분류)";
}

const median = (a) => {
  if (!a.length) return null;
  const s = [...a].sort((x, y) => x - y), m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
};

// ---------- the whole analysis
// Returns rows (one per infra item, KEV and CVSS 9.0+ merged by CVE id), per-layer stats, SLA buckets and breakdowns.
export function analyze(data, { days = 90 } = {}) {
  const from = daysAgo(days), d30 = daysAgo(30), d14 = daysAgo(14), d7 = daysAgo(7);
  const rows = new Map();
  const add = (it, kind, date) => {
    if (date < from) return;
    const layer = classify(it);
    if (!layer) return;
    const prev = rows.get(it.id);
    // KEV wins: its record carries ransomware, forensic and due fields
    if (prev && prev.kind === "kev") { if (it.epss != null && prev.it.epss == null) prev.it = { ...prev.it, epss: it.epss }; return; }
    const merged = prev ? { ...prev.it, ...it } : it;
    const { p, why } = priority(merged, kind, layer);
    rows.set(it.id, { id: it.id, it: merged, kind, layer, date, p, why, ex: exploitState(merged, kind), rce: isRce(merged), attack: attackClass(merged) });
  };
  data.kev.forEach((k) => add(k, "kev", k.added));
  data.critical.forEach((c) => add(c, "critical", c.published));
  const all = [...rows.values()].sort((a, b) => a.p - b.p || rank(b) - rank(a) || (a.date < b.date ? 1 : -1));

  const layers = LAYERS.map((l) => {
    const r = all.filter((x) => x.layer === l.key);
    const kev = r.filter((x) => x.ex === "kev");
    const kev30 = kev.filter((x) => x.date >= d30).length;
    const kevPrev = kev.filter((x) => x.date < d30 && x.date >= daysAgo(90)).length; // 60 days before that
    const lags = kev.map((x) => x.it.lagDays).filter((d) => d != null && d >= 0);
    return {
      key: l.key, label: l.label, short: l.short,
      total: r.length, kev: kev.length, kev30, kevPrevAvg30: kevPrev / 2,
      crit14: r.filter((x) => x.kind === "critical" && x.date >= d14).length,
      rce: r.filter((x) => x.rce).length,
      sig: r.filter((x) => x.ex !== "none").length,
      ransomware: r.filter((x) => x.it.ransomware === "Known").length,
      forensic: r.filter((x) => x.it.forensic).length,
      p0: r.filter((x) => x.p === 0).length, p1: r.filter((x) => x.p === 1).length,
      maxEpss: Math.max(0, ...r.map((x) => x.it.epss || 0)),
      lagMedian: median(lags), lagFast: lags.filter((d) => d <= 7).length, lagKnown: lags.length,
      vendors: topCount(r.map((x) => vendorName(x.it)), 3),
    };
  });

  const kevAll = all.filter((x) => x.ex === "kev");
  return {
    days, rows: all, layers,
    sla: SLA.map((s) => ({ ...s, n: all.filter((x) => x.p === s.p).length })),
    kpi: {
      p0: all.filter((x) => x.p === 0).length,
      p1: all.filter((x) => x.p === 1).length,
      kev7: kevAll.filter((x) => x.date >= d7).length,
      kev30: kevAll.filter((x) => x.date >= d30).length,
      edgeKev30: kevAll.filter((x) => x.date >= d30 && x.layer === "edge").length,
      forensic: kevAll.filter((x) => x.it.forensic).length,
      ransomware: kevAll.filter((x) => x.it.ransomware === "Known").length,
      lagMedian: median(kevAll.map((x) => x.it.lagDays).filter((d) => d != null && d >= 0)),
    },
    attack: topCount(all.filter((x) => x.ex !== "none").map((x) => x.attack), 8),
    vector: topCount(all.map((x) => vecLabel(x.it)), 6),
    vendors: topCount(kevAll.map((x) => vendorName(x.it)), 10),
    forensic: kevAll.filter((x) => x.it.forensic || x.it.ransomware === "Known"),
  };
}

const rank = (r) => (r.ex === "kev" ? 4 : r.ex === "active" ? 3 : r.ex === "poc" ? 2 : 0) + (r.rce ? 2 : 0) + (r.it.epss || 0) + (r.it.score || 0) / 10;

export function vendorName(it) {
  const v = (it.vendor || "").trim();
  return !v || /^(n\/a|unknown)$/i.test(v) ? it.assigner || "(미상)" : v.replace(/_/g, " ");
}

function vecLabel(it) {
  if (!it.av) return "(벡터 없음)";
  const av = { N: "네트워크", A: "인접망", L: "로컬", P: "물리" }[it.av] || it.av;
  if (it.av !== "N") return av;
  return av + (it.pr === "N" ? " · 인증 없음" : " · 인증 필요");
}

function topCount(arr, n) {
  const m = new Map();
  arr.forEach((v) => m.set(v, (m.get(v) || 0) + 1));
  return [...m.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, n).map(([label, count]) => ({ label, count }));
}

// Vendor update groups (제품 업데이트) that touch infrastructure, newest first.
export function infraUpdates(data, days = 30) {
  const from = daysAgo(days);
  return data.updates
    .filter((g) => g.date >= from)
    .map((g) => ({ g, layer: classify({ vendor: g.vendor, products: g.products }) }))
    .filter((x) => x.layer);
}

// ---------- 오늘 점검할 것
const addDays = (d, n) => { const t = new Date(d + "T00:00:00Z"); t.setUTCDate(t.getUTCDate() + n); return t.toISOString().slice(0, 10); };
const DUE_DAYS = [1, 3, 7, 30];
const prodOf = (it) => [it.vendor, it.product].filter((x) => x && x !== "n/a").join(" ");

// Concrete steps for one CVE, in the order an infra engineer works through them.
export function checkSteps(r) {
  const it = r.it, L = layerOf(r.layer), fix = fixText(it.fix);
  const s = ["자산 대장에서 " + (prodOf(it) || "해당 제품") + " 사용 여부·버전 확인"];
  if (r.rce || r.layer === "edge" || r.layer === "mft") s.push("인터넷 노출 여부 확인(방화벽 정책·외부 스캔), 노출돼 있으면 패치 전 접근 차단");
  s.push(fix ? "업데이트: " + fix : "벤더 공지에서 고정 버전 확인 후 업데이트" + (it.action ? " (CISA: " + it.action.slice(0, 120) + ")" : ""));
  if (it.forensic || it.ransomware === "Known" || r.ex === "kev") s.push("침해 흔적 점검: " + L.today);
  s.push("적용 후 버전·재시작 반영 확인, 처리 결과 기록");
  return s;
}

// Today's checklist: [{id, level (0..3), title, due?, overdue?, detail?, steps?[], cve?}]
export function todayChecks(data, A, today = daysAgo(0)) {
  const out = [];
  A.rows.filter((r) => r.p <= 1).slice(0, 15).forEach((r) => {
    const due = addDays(r.date, DUE_DAYS[r.p]);
    const late = Math.round((new Date(today) - new Date(due)) / 864e5);
    out.push({
      id: "cve:" + r.id, level: r.p, cve: r.id,
      title: (r.p === 0 ? "긴급 패치" : "패치 일정") + " · " + (prodOf(r.it) || r.id) + " (" + layerOf(r.layer).short + ")",
      due, overdue: late > 0 ? late : 0, detail: r.why.join(" · "), steps: checkSteps(r),
    });
  });
  const fo = A.forensic.filter((r) => r.p > 1);
  if (fo.length) out.push({ id: "forensic", level: 1, title: "침해 흔적 점검 " + fo.length + "건", detail: fo.slice(0, 5).map((r) => r.id + " " + prodOf(r.it)).join(", "),
    steps: ["패치 여부와 별개로 해당 장비·서버의 관리자 계정, 예약 작업, 웹셸, 비정상 외부 접속 로그 확인", "의심 흔적이 있으면 격리 후 보안팀 공유"] });
  infraUpdates(data, 3).slice(0, 6).forEach(({ g, layer }) => out.push({
    id: "upd:" + g.gid, level: 2, title: "업데이트 공지 확인 · " + g.vendor + " " + (g.products || []).slice(0, 3).join(", ") + " (" + layerOf(layer).short + ")",
    detail: "CVE " + (g.count || g.cves.length) + "건, 최고 " + g.maxScore.toFixed(1) + "점" + (g.nRemote ? ", 원격·무인증 " + g.nRemote + "건" : "") + (g.kev.length ? ", 실제 악용 포함" : ""),
    steps: ["사용 중인 제품·버전인지 확인", "정기 패치 일정에 넣거나, 원격·무인증이면 이번 주 안에 적용"],
  }));
  if (A.kpi.edgeKev30) out.push({ id: "r:edge", level: 3, title: "경계 장비 관리 인터페이스 외부 노출 점검", detail: "최근 30일 경계 장비 실제 악용 " + A.kpi.edgeKev30 + "건", steps: ["VPN·방화벽 관리 GUI·SSH가 인터넷에서 열려 있지 않은지 외부에서 확인"] });
  if (A.kpi.ransomware) out.push({ id: "r:backup", level: 3, title: "백업 성공·불변(오프라인) 사본 확인", detail: "랜섬웨어 연관 인프라 취약점 " + A.kpi.ransomware + "건", steps: ["어제 백업 작업 성공 여부와 불변 사본 보존 상태 확인"] });
  out.push({ id: "r:patch", level: 3, title: "어제 실패한 패치 작업·재부팅 대기 서버 확인", steps: ["패치 관리 도구에서 실패·보류 항목을 확인해 오늘 재시도"] });
  return out;
}

// ---------- plain-text report for a ticket, mail or chat
export function infraReport(data, A, checked = {}, T = todayChecks(data, A)) {
  const gen = data.meta ? new Date(data.meta.generatedAt).toLocaleDateString("ko-KR") : "";
  const L = ["[KCN 인프라 분석] " + gen + " 기준 · 최근 " + A.days + "일", ""];
  L.push("■ 요약");
  L.push("- 즉시 조치 P0 " + A.kpi.p0 + "건 · P1 " + A.kpi.p1 + "건");
  L.push("- 실제 악용(KEV) 7일 " + A.kpi.kev7 + "건 / 30일 " + A.kpi.kev30 + "건 (경계 장비 " + A.kpi.edgeKev30 + "건)");
  if (A.kpi.lagMedian != null) L.push("- 인프라 KEV의 공개→악용 확인 중간값 " + A.kpi.lagMedian + "일");
  L.push("", "■ 오늘 점검할 것 (" + T.length + "건)");
  T.forEach((t) => L.push("- [" + (checked[t.id] ? "x" : " ") + "] " + t.title + (t.due ? " — 기한 " + t.due + (t.overdue ? " (" + t.overdue + "일 초과)" : "") : "") + (t.detail ? " — " + t.detail : "")));
  L.push("", "■ 계층별 (실제 악용 / 30일 / 원격·무인증 / P0)");
  A.layers.filter((l) => l.total).forEach((l) => L.push("- " + l.label + ": " + l.kev + " / " + l.kev30 + " / " + l.rce + " / " + l.p0));
  [0, 1].forEach((p) => {
    const r = A.rows.filter((x) => x.p === p);
    if (!r.length) return;
    L.push("", "■ " + SLA[p].label + " (" + r.length + "건)");
    r.slice(0, 15).forEach((x) => L.push("- " + x.id + " " + [x.it.vendor, x.it.product].filter(Boolean).join(" ") + " [" + layerOf(x.layer).short + "] — " + x.why.join(", ")));
    if (r.length > 15) L.push("- 그 외 " + (r.length - 15) + "건");
  });
  if (A.forensic.length) {
    L.push("", "■ 침해 흔적 점검 권고 (" + A.forensic.length + "건)");
    A.forensic.slice(0, 10).forEach((x) => L.push("- " + x.id + " " + [x.it.vendor, x.it.product].filter(Boolean).join(" ") + (x.it.ransomware === "Known" ? " (랜섬웨어)" : "")));
  }
  L.push("", "출처: CISA KEV, CVE List V5, CISA SSVC, FIRST EPSS · " + location.origin + location.pathname + "#infra");
  return L.join("\n");
}

