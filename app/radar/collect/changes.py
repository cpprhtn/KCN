"""changes: diff events between runs (newly exploited, PoC, ransomware), merged per day and kept CHANGES_KEEP_DAYS."""
from .common import CHANGES_KEEP_DAYS, days_ago


def merge(prior_days, events, has_prior_state, now, today):
    days = {d["date"]: d for d in prior_days if d.get("date", "") >= days_ago(today, CHANGES_KEEP_DAYS)}
    if has_prior_state:  # only diff against a real previous state
        today_s = today.isoformat()
        day = days.setdefault(today_s, {"date": today_s, "items": []})
        seen = {(e["type"], e["id"]) for e in day["items"]}
        for e in events:
            if (e["type"], e["id"]) not in seen:
                day["items"].append(e)
                seen.add((e["type"], e["id"]))
        day["runAt"] = now.isoformat(timespec="seconds")
    return {"days": sorted(days.values(), key=lambda d: d["date"], reverse=True)}
