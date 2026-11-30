import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { useApp } from "../lib/AppContext.jsx";
import { termLabel, TERMS } from "../lib/terms.js";

// A badge that explains itself: click or tap shows a one-line tip; Esc or a click elsewhere closes it.
// Developer mode swaps the label for a plain-language one (lib/terms.js).
//   <Term k="kev" cls="kev" />            badge
//   <Term k="epss" cls="info" v={0.34} />  badge with a value
//   <Term k="kev" cls="kev" n={3} />       badge with a count ("실제 악용 (KEV) 3건")
//   <Term k="cvss" className="score crit">…</Term>  any element (e.g. a score box) as the trigger
export function Term({ k, cls = "plain", v, n, className, children }) {
  const { mode } = useApp();
  const [open, setOpen] = useState(false);
  const ref = useRef(null);
  const id = useId();
  const t = TERMS[k];

  useEffect(() => {
    if (!open) return;
    const off = (e) => { if (ref.current && !ref.current.contains(e.target)) setOpen(false); };
    const esc = (e) => { if (e.key === "Escape") setOpen(false); };
    document.addEventListener("pointerdown", off);
    document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("pointerdown", off); document.removeEventListener("keydown", esc); };
  }, [open]);

  // keep the tip inside the window on the right edge
  const pop = useRef(null);
  useLayoutEffect(() => {
    const el = pop.current;
    if (!open || !el || getComputedStyle(el).position === "fixed") return;
    el.style.left = "0px";
    const over = el.getBoundingClientRect().right - (window.innerWidth - 12);
    if (over > 0) el.style.left = -over + "px";
  }, [open]);

  if (!t) return children || null;
  return (
    // focus moving to another badge (keyboard) closes this one
    <span className="term-w" ref={ref} onBlur={(e) => { if (!ref.current.contains(e.relatedTarget)) setOpen(false); }}>
      <button type="button" className={className || "b term " + cls} aria-expanded={open} aria-describedby={open ? id : undefined}
        onClick={(e) => { e.stopPropagation(); setOpen(!open); }}>
        {children || termLabel(k, mode, v) + (n != null ? " " + n + "건" : "")}
      </button>
      {open && <span role="tooltip" id={id} className="term-pop" ref={pop}>{t.tip}</span>}
    </span>
  );
}
