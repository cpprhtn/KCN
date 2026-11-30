// Every badge term in one place: the label, a plain-language rewording (dev) and a one-line tip.
// Labels can be functions of a value (score, probability). The sidebar glossary is built from the same table.
const pct = (x) => (x * 100 >= 10 ? (x * 100).toFixed(0) : (x * 100).toFixed(1)) + "%";

export const TERMS = {
  kev: { sec: "실제 악용 (KEV)", dev: "이미 공격에 쓰이는 중", gloss: "실제 악용 (KEV)",
    tip: "미국 CISA가 \"실제 공격에 쓰였다\"고 확인한 취약점 목록(KEV)에 올라 있습니다. 점수와 상관없이 가장 먼저 처리합니다." },
  active: { sec: "악용 확인", dev: "공격에 쓰인 것이 확인됨",
    tip: "CISA가 붙이는 SSVC 평가에서 실제 악용(active)으로 표시됐습니다. KEV 등재 전 단계인 경우가 많습니다." },
  ransomware: { sec: "랜섬웨어에 쓰임", dev: "랜섬웨어 공격에 쓰임",
    tip: "CISA가 랜섬웨어 공격에 쓰인 것을 확인했습니다. 패치와 함께 백업·침해 여부를 점검하세요." },
  forensic: { sec: "침해 흔적도 점검", dev: "이미 뚫렸는지도 확인 필요",
    tip: "CISA가 패치만으로는 부족하고, 이미 침해됐는지 흔적(로그·계정·파일)까지 확인하라고 권고한 취약점입니다." },
  poc: { sec: "PoC 공개", dev: "공격 코드 공개됨", gloss: "PoC 공개",
    tip: "공격 방법을 보여 주는 코드가 공개됐습니다. 곧 실제 공격으로 이어지기 쉽습니다." },
  cvss: { sec: (v) => "CVSS " + Number(v).toFixed(1), dev: (v) => "심각도 " + Number(v).toFixed(1) + "/10", gloss: "CVSS 점수",
    tip: "0~10점 심각도입니다. 9.0 이상이 Critical. 점수가 높아도 실제 공격이 없을 수 있고, 반대도 있습니다." },
  epss: { sec: (v) => "EPSS " + pct(v), dev: (v) => "30일 내 공격 가능성 " + pct(v), gloss: "EPSS",
    tip: "FIRST가 매일 계산하는 \"30일 안에 실제 공격에 쓰일 확률\"입니다. 10%만 넘어도 상위 몇 % 안에 드는 높은 값입니다." },
  rce: { sec: "인증 없이 원격", dev: "인터넷에서 로그인 없이 공격 가능", gloss: "인증 없이 원격",
    tip: "로그인 없이 네트워크 너머에서 공격할 수 있습니다. 외부에 열린 서비스라면 특히 급합니다." },
  edge: { sec: "경계 장비", dev: "VPN·방화벽 같은 외부 노출 장비", gloss: "경계 장비",
    tip: "VPN·방화벽·공유기처럼 인터넷과 내부망 사이에 있는 장비입니다. 공개 직후 대량 스캔이 시작됩니다." },
  auto: { sec: "공격 자동화 가능", dev: "자동으로 대량 공격 가능",
    tip: "CISA SSVC 평가에서 공격을 자동화해 여러 대상을 한꺼번에 노릴 수 있다고 본 취약점입니다." },
  mal: { sec: "악성코드 포함", dev: "설치하면 안 되는 가짜 패키지",
    tip: "OpenSSF가 악성코드로 확인한 패키지입니다. 설치했다면 지우고 그 기기에 있던 키·토큰을 교체하세요." },
  ghsa: { sec: "GitHub 보안 권고", dev: "GitHub 보안 권고",
    tip: "GitHub Advisory Database에서 검수한 오픈소스 패키지 보안 권고(GHSA)입니다." },
  mt: { sec: "기계 번역", dev: "자동 번역",
    tip: "영문 원문을 LibreTranslate로 번역했습니다. 어색하면 원문을 함께 확인하세요." },
  pending: { sec: "번역 대기 중", dev: "번역 대기 중",
    tip: "아직 번역하지 못해 원문이 그대로 보입니다. 번역은 서버에서 차례로 처리됩니다." },
  knvd: { gloss: "KNVD", tip: "KISA 보안취약점 정보포털입니다. 국내 제품 취약점과 보안공지를 한국어로 냅니다." },
  kisa: { gloss: "KISA 보호나라", tip: "한국인터넷진흥원의 보안 공지 게시판입니다. 국산 소프트웨어 권고가 가장 빠르게 올라옵니다." },
  psirt: { gloss: "PSIRT", tip: "제조사의 제품 보안 대응팀입니다. Cisco·Fortinet 같은 벤더가 자기 제품 취약점과 패치를 직접 공지합니다." },
  done: { gloss: "확인함", tip: "처리했거나 해당 없음을 확인한 항목입니다. 오늘의 판정에서 빠집니다(이 브라우저에만 저장)." },
};

export const GLOSSARY = ["kev", "cvss", "epss", "poc", "rce", "edge", "knvd", "kisa", "psirt", "done"];

export function termLabel(k, v) {
  const t = TERMS[k];
  if (!t) return k;
  const l = t.sec || t.gloss;
  return typeof l === "function" ? l(v) : l;
}

// The tip, led by the plain rewording when there is one: "쉽게 말해 '인터넷에서 로그인 없이 공격 가능'. …"
export function termTip(k, v) {
  const t = TERMS[k];
  if (!t) return "";
  const plain = typeof t.dev === "function" ? (v != null ? t.dev(v) : "") : t.dev;
  return plain && plain !== termLabel(k, v) ? "쉽게 말해 '" + plain + "'. " + t.tip : t.tip;
}
