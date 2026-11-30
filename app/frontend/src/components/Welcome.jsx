import { useState } from "react";
import { useApp } from "../lib/AppContext.jsx";
import { LS } from "../lib/util.js";

// Shown once per browser: which mode fits you, and what the colors mean. Default mode stays 보안 운영.
export function Welcome() {
  const { mode, setMode } = useApp();
  const [open, setOpen] = useState(() => !LS.get("kcn.welcome", false));
  if (!open) return null;
  const close = (m) => { if (m) setMode(m); LS.set("kcn.welcome", true); setOpen(false); };
  return (
    <div className="panel welcome" role="region" aria-label="처음 오신 분께">
      <div className="welcome-h">
        <b>처음 오셨나요?</b>
        <button className="icon-btn" type="button" aria-label="닫기" onClick={() => close()}>×</button>
      </div>
      <p>KCN은 지금 실제로 공격에 쓰이는 취약점부터 보여 주는 한국어 취약점 알림판입니다. 쓰는 사람에 맞춰 보기 방식을 고를 수 있고, 위쪽 버튼으로 언제든 바꿀 수 있습니다.</p>
      <div className="welcome-modes">
        <button type="button" className={"welcome-mode" + (mode === "sec" ? " on" : "")} onClick={() => close("sec")}>
          <b>보안 운영</b><span>KEV·경계 장비·국내 공지 중심. 보안 담당자용</span>
        </button>
        <button type="button" className={"welcome-mode" + (mode === "dev" ? " on" : "")} onClick={() => close("dev")}>
          <b>개발자</b><span>내 프로젝트 패키지·프레임워크 중심, 쉬운 말. 바이브코더용</span>
        </button>
      </div>
      <p className="welcome-legend">
        색이 뜻하는 것: <span className="b kev">빨강</span> 실제 악용·악성 패키지 <span className="b poc">주황</span> 공격 코드(PoC) 공개 <span className="b crit-n">진한 회색</span> 점수만 높음 <span className="b info">회색</span> 참고 정보. 밑줄 있는 배지를 누르면 뜻이 나옵니다.
      </p>
    </div>
  );
}
