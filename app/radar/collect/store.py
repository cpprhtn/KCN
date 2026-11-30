"""Writing a collection run: snapshots, state tables, permanent history and the translation queue, in one transaction."""
from psycopg.types.json import Jsonb

from .. import config, db, translate
from .classify import is_hot


def translation_candidates(kev_list, recent, updates, by_id, pkg_ghsa, archive_src):
    """(key, english text, priority) for translate.sync_queue. Lower priority = translated first."""
    cands = []
    for k in kev_list:
        cands.append((k["id"], k.get("summary") or k.get("name") or "", 0))
    for c in sorted(recent, key=lambda c: (is_hot(c), c["published"], c["score"]), reverse=True):
        cands.append((c["id"], c.get("summary") or "", 1))
    for g in updates:
        for it in g["items"][:10]:  # the rest are listed for the CVE page but not worth the translation time
            cands.append((it["id"], by_id[it["id"]]["summary"] if it["id"] in by_id else it.get("d", ""), 2))
    if config.TRANSLATE_PACKAGES:
        for x in pkg_ghsa:
            cands.append((x["id"], x.get("s") or "", 3))
    if config.TRANSLATE_ARCHIVE:
        for c in archive_src:
            cands.append((c["id"], c.get("summary") or "", 4))
    return cands


def store_item(c):
    # The artifact version trimmed this to 240 chars to fit its file limit. Keeping the full 420 here means a
    # stored item's text matches a freshly fetched one, so translations are not redone every run.
    return dict(c)


def save(conn, docs, crit_all, kevcache, kisa_items, changes, cands, keep_extra):
    """Returns ({snapshot name: size}, translation queue status)."""
    sizes = {}
    with conn.cursor() as cur:
        for name, body in docs.items():
            sizes[name] = db.put_snapshot(cur, name, body)
        cur.execute("TRUNCATE cve_store")
        with cur.copy("COPY cve_store (cve_id, published, score, vendor, major, item) FROM STDIN") as cp:
            for c in crit_all:
                cp.write_row((c["id"], c["published"], c["score"], c.get("vendor") or "", c.get("major") or "", db.dumps(store_item(c))))
        cur.execute("TRUNCATE kev_cache")
        with cur.copy("COPY kev_cache (cve_id, row) FROM STDIN") as cp:
            for k, v in kevcache.items():
                cp.write_row((k, db.dumps(v)))
        cur.execute("TRUNCATE kisa_notices")
        for k in kisa_items:
            cur.execute("INSERT INTO kisa_notices (ntt, date, item) VALUES (%s, %s, %s)", (k["ntt"], k["date"], Jsonb(k)))
        # permanent history (never pruned)
        cur.executemany("""INSERT INTO cve_history (cve_id, published, score, vendor, item) VALUES (%s, %s, %s, %s, %s)
                           ON CONFLICT (cve_id) DO UPDATE SET published = EXCLUDED.published, score = EXCLUDED.score,
                             vendor = EXCLUDED.vendor, item = EXCLUDED.item, last_seen = now()""",
                        [(c["id"], c["published"], c["score"], c.get("vendor") or "", Jsonb(store_item(c))) for c in crit_all])
        cur.executemany("""INSERT INTO kisa_history (ntt, date, item) VALUES (%s, %s, %s)
                           ON CONFLICT (ntt) DO UPDATE SET date = EXCLUDED.date, item = EXCLUDED.item""",
                        [(k["ntt"], k["date"], Jsonb(k)) for k in kisa_items])
        cur.execute("TRUNCATE change_days")
        for d in changes["days"]:
            cur.execute("INSERT INTO change_days (day, item) VALUES (%s, %s)", (d["date"], Jsonb(d)))
        tq = translate.sync_queue(cur, cands, keep_extra)
        sizes["ko"] = translate.build_ko_snapshot(cur)
    conn.commit()
    return sizes, tq
