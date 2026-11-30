import { useState } from "react";
import { LS } from "../lib/util.js";

// Shown once per browser: where each kind of visitor should start, and what the colors mean.
export function Welcome() {
  const [open, setOpen] = useState(() => !LS.get("kcn.welcome", false));
  if (!open) return null;
  const close = () => { LS.set("kcn.welcome", true); setOpen(false); };
  return (
    <div className="panel welcome" role="region" aria-label="처음 오신 분께">
      <div className="welcome-h">
        <b>처음 오셨나요?</b>
        <button className="icon-btn" type="button" aria-label="닫기" onClick={close}>×</button>
      </div>
      <p>KCN은 지금 실제로 공격에 쓰이는 취약점부터 보여 주는 한국어 취약점 알림판입니다.</p>
      <div className="welcome-modes">
        <a className="welcome-mode" href="#kev" onClick={close}>
          <b>보안 담당자라면</b><span>오늘 판정 → 실제 악용 → 국내 공지·해외 권고 순서로 보세요.</span>
        </a>
        <a className="welcome-mode" href="#scan" onClick={close}>
          <b>개발자라면</b><span>내 프로젝트 검사에 package.json이나 lockfile을 넣어 보세요. 패키지 보안에서 악성 패키지도 확인할 수 있습니다.</span>
        </a>
      </div>
      <p className="welcome-legend">
        색이 뜻하는 것: <span className="b kev">빨강</span> 실제 악용·악성 패키지 <span className="b poc">주황</span> 공격 코드(PoC) 공개 <span className="b crit-n">진한 회색</span> 점수만 높음 <span className="b info">회색</span> 참고 정보. 밑줄 있는 배지를 누르면 쉬운 설명이 나옵니다.
      </p>
    </div>
  );
}
