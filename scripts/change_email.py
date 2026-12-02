#!/usr/bin/env python3
"""Jämför två versioner av regel-CSV:n (på Source + Rule ID, reserv Source URL) och skapar ett mail
med förändringarna sorterade efter MITRE ATT&CK-taktik.

Exempel:
  python3 scripts/change_email.py gammal.csv ny.csv --out utskick/2026-11-29
  python3 scripts/change_email.py gammal-c2.csv ny-c2.csv gammal-ia.csv ny-ia.csv --out ...   # flera taktiker
  -> utskick/2026-11-29.html, .txt och .eml (öppnas direkt i Outlook/Mail)

CSV-kolumner: Rule ID, Title, Source, Technique IDs, Technique Names, Severity,
Platform / Log Source, Created, Source URL, Ingested At (+ mappningskolumnerna från attack_mapping.py)

Sektionen "Förändrad täckning per detection strategy" räknas fram för båda versionerna med
samma ATT&CK-data (attack_mapping.py), så den visar förändringar som beror på reglerna.
"""
import argparse, csv, html, json, pathlib, re, sys
from datetime import date
from email.message import EmailMessage
from email.utils import formatdate
from string import Template

from attack_mapping import MAPPING_COLUMNS, Mapper, strategy_coverage
from priority import PRIORITY_CSV, covers, load_priority

ROOT = pathlib.Path(__file__).resolve().parent.parent
IGNORE = {"Ingested At", *MAPPING_COLUMNS}   # fält som inte räknas som ändring (mappningen visas i täckningssektionen)
SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info", ""]
SEV_COLOR = {"Critical": "#9b1c1c", "High": "#c2410c", "Medium": "#b7791f", "Low": "#2f855a", "Info": "#4a5568", "": "#718096"}
SHEET_URL = "https://docs.google.com/spreadsheets/d/1VDg0mFVtSwaF2d3OEVx9Y9vIztQrsYNtJitzHeiHpZE/edit?gid=359549217#gid=359549217"
TECH_RE = re.compile(r"T\d{4}(?:\.\d{3})?")
SOURCE_STATUS = ROOT / "data" / "source_status.json"

# Åtgärd per förändring, så att allvarlighetsgraden blir en instruktion och inte bara en etikett.
ACTIONS = ["Agera i dag", "Granska i veckan", "Logga", "Ingen åtgärd"]
ACTION_COLOR = {"Agera i dag": "#9b1c1c", "Granska i veckan": "#b7791f", "Logga": "#2f855a", "Ingen åtgärd": "#718096"}
ACTION_HELP = {
    "Agera i dag": "Nya regler med Critical/High, eller regler som höjts till Critical/High. Testa mot egna loggar och aktivera.",
    "Granska i veckan": "Nya Medium-regler och regler utan allvarlighetsgrad, ändrad titel, teknik eller allvar, samt borttagna regler. Kontrollera om ni använder dem.",
    "Logga": "Nya Low/Info-regler. Kan aktiveras som loggning utan larm.",
    "Ingen åtgärd": "Bara metadata har ändrats (datum, loggkälla, ID-format, länk).",
}
SUBSTANTIVE = {"Title", "Technique IDs", "Severity"}   # ändringar som påverkar vad regeln larmar på eller hur

# AI-relaterade regler mappas mot MITRE ATLAS (och PromptIntels IoPC-taxonomi där den har en direkt motsvarighet),
# så att de inte hamnar under "Saknar giltig teknik-ID". Mappningen görs på regelns titel och är heuristisk.
AI_RE = re.compile(r"\b(gen ?ai|llm|prompt injection|jailbreak|mcp|ai agent|agentic|copilot|bedrock|openai|chatgpt|gemini)\b", re.I)
ATLAS_MAP = [
    (re.compile(r"indirect prompt injection", re.I), [("AML.T0051.001", "LLM Prompt Injection: Indirect"), ("IOPC-T1.002", "Indirect Prompt Injection")]),
    (re.compile(r"prompt injection.*(user message|direct)", re.I), [("AML.T0051.000", "LLM Prompt Injection: Direct"), ("IOPC-T1.001", "Direct Prompt Injection")]),
    (re.compile(r"prompt injection", re.I), [("AML.T0051", "LLM Prompt Injection")]),
    (re.compile(r"jailbreak", re.I), [("AML.T0054", "LLM Jailbreak")]),
    (re.compile(r"system prompt", re.I), [("AML.T0056", "Extract LLM System Prompt")]),
    (re.compile(r"sensitive|leak|pii|secret", re.I), [("AML.T0057", "LLM Data Leakage")]),
    (re.compile(r"poison", re.I), [("IOPC-T3.002", "Tool and Context Poisoning")]),
    (re.compile(r"\bmcp\b|tool[- ]?(request|invocation|selection|call)|\bskills?\b|plugin", re.I), [("AML.T0053", "AI Agent Tool Invocation")]),
]


def load(*paths):
    """Läs en eller flera CSV:er (en per taktik). En fil som saknas räknas som tom."""
    rows = []
    for path in paths:
        if not pathlib.Path(path).exists():
            continue
        with open(path, newline="", encoding="utf-8-sig") as f:
            rows += list(csv.DictReader(f))
    # Nyckel: (Source, Rule ID), samma som uppdateringsautomatiseringen använder
    return {(r.get("Source", "").strip(), r["Rule ID"].strip()): r for r in rows if r.get("Rule ID", "").strip()}


def techs(row):
    return TECH_RE.findall(row.get("Technique IDs", ""))


def diff(old, new):
    only_new = [k for k in new if k not in old]
    only_old = [k for k in old if k not in new]
    # Reserv: samma Source URL men nytt Rule ID räknas som ändring, inte borttagen + ny
    by_url = {(k[0], (old[k].get("Source URL") or "").strip()): k for k in only_old if (old[k].get("Source URL") or "").strip()}
    pairs = []
    for k in list(only_new):
        ok = by_url.pop((k[0], (new[k].get("Source URL") or "").strip()), None)
        if ok:
            pairs.append((ok, k)); only_new.remove(k); only_old.remove(ok)
    added = [new[k] for k in only_new]
    removed = [old[k] for k in only_old]
    changed = []
    for ok, nk in pairs + [(k, k) for k in new.keys() & old.keys()]:
        k = nk
        fields = [(c, old[ok].get(c, ""), new[nk].get(c, "")) for c in new[nk]
                  if c not in IGNORE and (old[ok].get(c, "") or "").strip() != (new[nk].get(c, "") or "").strip()]
        if fields:
            changed.append((new[nk], fields))
    return added, changed, removed


def is_ai(row):
    return "genai" in (row.get("Platform / Log Source") or "").lower() or bool(AI_RE.search(row.get("Title") or ""))


def atlas(row):
    """ATLAS-/IoPC-ID:n för en AI-relaterad regel (tom lista för övriga)."""
    if not is_ai(row):
        return []
    for rx, ids in ATLAS_MAP:
        if rx.search(row.get("Title") or ""):
            return ids
    return []


def tactics_for(row, attack):
    out = set()
    for t in techs(row):
        info = attack["techniques"].get(t) or attack["techniques"].get(t.split(".")[0])
        if info:
            out.update(info["tactics"])
    if not out and is_ai(row):
        return {"_atlas"}
    return out or {"_okänd"}


def tech_text(row):
    """Teknik-ID:n, med ATLAS/IoPC för AI-regler."""
    ids = techs(row) + [i for i, _ in atlas(row)]
    return ", ".join(ids)


def sev_rank(s):
    s = (s or "").strip()
    return SEV_ORDER.index(s) if s in SEV_ORDER else len(SEV_ORDER)


def action_new(row):
    s = sev(row)
    return "Agera i dag" if s in ("Critical", "High") else "Logga" if s in ("Low", "Info") else "Granska i veckan"


def action_changed(row, fields):
    for c, o, n in fields:
        if c == "Severity" and (n or "").strip() in ("Critical", "High") and sev_rank(n) < sev_rank(o):
            return "Agera i dag"
    return "Granska i veckan" if {c for c, _, _ in fields} & SUBSTANTIVE else "Ingen åtgärd"


def source_problems(path, tactics, stale_hours, now=None, names=None):
    """Källor som inte gick att hämta, eller inte uppdaterats på länge, för de valda taktikerna.

    Returnerar (problem, as_of). Saknas statusfilen blir problemet just det: att vi inte vet om underlaget är komplett.
    """
    from datetime import datetime, timezone, timedelta
    now = now or datetime.now(timezone.utc)
    p = pathlib.Path(path) if path else None
    if not p or not p.exists():
        return ([dict(source="", text="Status för regelkällorna saknas, så det går inte att säga att underlaget är komplett.")], "")
    status = json.loads(p.read_text(encoding="utf-8"))
    names = names or {}
    parse = lambda x: datetime.fromisoformat(x.replace(" UTC", "+00:00")) if x else None
    out, oks = [], []
    for src, per in sorted(status.get("sources", {}).items()):
        for tac, st in sorted(per.items()):
            if tactics and tac not in tactics:
                continue
            ok, bad = parse(st.get("last_ok")), parse(st.get("last_failed"))
            if ok:
                oks.append(ok)
            if bad and (not ok or bad > ok):
                when = f", senast lyckad {ok:%Y-%m-%d}" if ok else ""
                out.append(dict(source=src, tactic=names.get(tac, tac), text=f"{src} kunde inte hämtas ({names.get(tac, tac)}{when}). Regler från källan är oförändrade sedan dess, så nya, ändrade och borttagna regler kan saknas."))
            elif ok and now - ok > timedelta(hours=stale_hours):
                out.append(dict(source=src, tactic=names.get(tac, tac), text=f"{src} har inte uppdaterats sedan {ok:%Y-%m-%d} ({names.get(tac, tac)})."))
    # Slå ihop samma källa över flera taktiker
    merged = {}
    for x in out:
        merged.setdefault(x["source"], x)
        if x is not merged[x["source"]]:
            merged[x["source"]].setdefault("more", 0)
            merged[x["source"]]["more"] += 1
    probs = []
    for x in merged.values():
        t = x["text"]
        if x.get("more"):
            t = t.replace(f"({x['tactic']}", f"({x['tactic']} och {x['more']} {'taktik' if x['more'] == 1 else 'taktiker'} till")
        probs.append(dict(source=x["source"], text=t))
    as_of = min(oks).strftime("%Y-%m-%d %H:%M UTC") if oks else ""
    return probs, as_of


def coverage(rows, attack):
    cov = {}
    for r in rows.values():
        for t in techs(r):
            cov[t] = cov.get(t, 0) + 1
    return cov


def sev(row):
    return (row.get("Severity") or "").strip()


def sev_key(row):
    s = sev(row)
    return (SEV_ORDER.index(s) if s in SEV_ORDER else len(SEV_ORDER), row.get("Title", ""))


e = html.escape
TH = 'style="text-align:left;padding:6px 8px;background:#eef1f5;font-size:12px;border-bottom:1px solid #dde1e6;"'
TD = 'style="padding:6px 8px;font-size:13px;border-bottom:1px solid #eef1f5;vertical-align:top;"'


def badge(s):
    return f'<span style="display:inline-block;padding:1px 6px;border-radius:3px;font-size:11px;color:#fff;background:{SEV_COLOR.get(s, "#718096")};">{e(s or "Ej angiven")}</span>'


def action_badge(a):
    return f'<span style="display:inline-block;padding:1px 6px;border-radius:3px;font-size:11px;color:#fff;background:{ACTION_COLOR[a]};white-space:nowrap;">{e(a)}</span>'


def box(title, inner, color="#1f3864", bg="#f4f7fb"):
    return (f'<tr><td style="padding:8px 24px;"><div style="border-left:4px solid {color};background:{bg};padding:10px 14px;">'
            f'<h3 style="margin:0 0 6px 0;font-size:16px;color:{color};">{e(title)}</h3>{inner}</div></td></tr>')


def title_link(r):
    url = (r.get("Source URL") or "").strip()
    t = e(r.get("Title", ""))
    return f'<a href="{e(url)}" style="color:#1d4ed8;text-decoration:none;">{t}</a>' if url.startswith("http") else t


def table(head, rows):
    h = "".join(f"<th {TH}>{x}</th>" for x in head)
    b = "".join("<tr>" + "".join(f"<td {TD}>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;margin:4px 0 14px 0;"><tr>{h}</tr>{b}</table>'


def strategy_changes(old, new, attack, tactics):
    """Förändrad täckning per detection strategy och plattform (analys) för valda taktiker."""
    if not attack.get("detection_strategies"):
        return [], []
    m = Mapper(attack)
    rows, totals = [], []
    for tac in tactics:
        if not m.tactic_strategies(tac):
            continue
        co, cn = strategy_coverage(old.values(), m, tac), strategy_coverage(new.values(), m, tac)
        name = next((t["name"] for t in attack["tactics"] if t["short"] == tac), tac)
        totals.append((name, sum(1 for c in co.values() if c["rules"]), sum(1 for c in cn.values() if c["rules"]), len(cn),
                       sum(1 for c in co.values() for k in c["analytics"].values() if k),
                       sum(1 for c in cn.values() for k in c["analytics"].values() if k),
                       sum(len(c["analytics"]) for c in cn.values())))
        for det in cn:
            o, n = co[det], cn[det]
            plat = lambda a: ", ".join(m.analytics[a]["platforms"])
            gained = [plat(a) for a in n["analytics"] if n["analytics"][a] and not o["analytics"][a]]
            lost = [plat(a) for a in n["analytics"] if o["analytics"][a] and not n["analytics"][a]]
            if o["rules"] == n["rules"]:
                continue
            if not o["rules"] and n["rules"]:
                status = "Ny täckning"
            elif o["rules"] and not n["rules"]:
                status = "Tappad täckning"
            elif lost:
                status = "Tappad plattform"
            elif gained:
                status = "Ny plattform"
            else:
                status = "Ändrade regler"
            rows.append(dict(tactic=name, det=det, name=m.strategies[det]["name"], techs=", ".join(m.strategies[det]["techniques"]),
                             before=len(o["rules"]), after=len(n["rules"]), gained=gained, lost=lost, status=status))
    order = ["Tappad täckning", "Tappad plattform", "Ny täckning", "Ny plattform", "Ändrade regler"]
    rows.sort(key=lambda r: (order.index(r["status"]), r["det"]))
    return rows, totals


def priority_changes(old, new, added, changed, removed, prio):
    """Per prioriterad teknik: regler före/efter och vilka regler som är nya, ändrade eller borttagna."""
    out = []
    for p in prio:
        t = p["technique_id"]
        hit = lambda r: covers(t, techs(r))
        out.append(dict(rank=p["rank"], tech=t, focus=p["focus"],
                        before=sum(1 for r in old.values() if hit(r)), after=sum(1 for r in new.values() if hit(r)),
                        focus_after={s: sum(1 for r in new.values() if covers(s, techs(r))) for s in p["focus"]},
                        new=[r for r in added if hit(r)], chg=[r for r, _ in changed if hit(r)],
                        rem=[r for r in removed if hit(r)]))
    return out


def build(old, new, attack, args):
    added, changed, removed = diff(old, new)
    tnames = {t["short"]: (t["id"], t["name"]) for t in attack["tactics"]}
    order = [t["short"] for t in attack["tactics"]] + ["_atlas", "_okänd"]
    tnames["_atlas"] = ("ATLAS", "AI-system (MITRE ATLAS)")
    tnames["_okänd"] = ("", "Saknar giltig teknik-ID")
    groups = {s: {"new": [], "chg": [], "rem": []} for s in order}
    for r in added:
        for s in tactics_for(r, attack): groups[s]["new"].append(r)
    for r, f in changed:
        for s in tactics_for(r, attack): groups[s]["chg"].append((r, f))
    for r in removed:
        for s in tactics_for(r, attack): groups[s]["rem"].append(r)
    active = [s for s in order if any(groups[s].values())]

    # Summering
    srows = [[e(f"{tnames[s][0]} {tnames[s][1]}".strip()), len(groups[s]["new"]), len(groups[s]["chg"]), len(groups[s]["rem"])] for s in active]
    summary = table(["Taktik", "Nya", "Ändrade", "Borttagna"], srows) if srows else "<p>Inga förändringar.</p>"

    # Höjdpunkter: nya/ändrade Critical/High
    hi = sorted([r for r in added if sev(r) in ("Critical", "High")], key=sev_key)
    highlights = ""
    if hi:
        rows = [[action_badge("Agera i dag"), badge(sev(r)), title_link(r), e(tech_text(r)), e(r.get("Source", ""))] for r in hi[:args.max_highlights]]
        more = f'<p style="font-size:12px;color:#616e7c;margin:0;">…och {len(hi) - args.max_highlights} till.</p>' if len(hi) > args.max_highlights else ""
        highlights = ('<tr><td style="padding:8px 24px;"><h3 style="margin:8px 0;font-size:16px;color:#1f3864;">Att uppmärksamma: nya regler med hög allvarlighetsgrad</h3>'
                      + table(["Åtgärd", "Allvar", "Regel", "Teknik", "Källa"], rows) + more + "</td></tr>")

    # Täckningsförändring
    c_old, c_new = coverage(old, attack), coverage(new, attack)
    gained = sorted(t for t in c_new if t not in c_old)
    lost = sorted(t for t in c_old if t not in c_new)
    name = lambda t: attack["techniques"].get(t, {}).get("name", "")
    cov_html = ""
    if gained or lost:
        rows = [["Ny täckning", e(t), e(name(t)), c_new[t]] for t in gained] + [["<b style=\"color:#9b1c1c;\">Tappad täckning</b>", e(t), e(name(t)), 0] for t in lost]
        cov_html = ('<tr><td style="padding:8px 24px;"><h3 style="margin:8px 0;font-size:16px;color:#1f3864;">Förändrad täckning av tekniker</h3>'
                    + table(["", "Teknik-ID", "Namn", "Regler nu"], rows) + "</td></tr>")

    # Täckning per detection strategy
    st_rows, st_totals = strategy_changes(old, new, attack, args.coverage_tactic)
    strat_html = ""
    if st_totals:
        STC = {"Tappad täckning": "#9b1c1c", "Tappad plattform": "#c2410c", "Ny täckning": "#2f855a", "Ny plattform": "#2f855a", "Ändrade regler": "#4a5568"}
        intro = "".join(f'<p style="margin:0 0 6px 0;font-size:13px;">{e(t)}: <b>{a} av {tot}</b> detection strategies har regler (före: {b}), '
                        f'<b>{an} av {atot}</b> analyser/plattformar (före: {ab}).</p>' for t, b, a, tot, ab, an, atot in st_totals)
        if st_rows:
            body = table(["", "Strategi", "Teknik", "Regler", "Plattformar"],
                         [[f'<b style="color:{STC[r["status"]]};">{e(r["status"])}</b>',
                           f'<a href="https://attack.mitre.org/detectionstrategies/{e(r["det"])}" style="color:#1d4ed8;text-decoration:none;">{e(r["det"])}</a> {e(r["name"])}',
                           e(r["techs"]), f'{r["before"]}&nbsp;→&nbsp;{r["after"]}',
                           "<br>".join([f'<span style="color:#2f855a;">+ {e(p)}</span>' for p in r["gained"]]
                                       + [f'<span style="color:#9b1c1c;">− {e(p)}</span>' for p in r["lost"]])]
                          for r in st_rows])
        else:
            body = '<p style="margin:0 0 12px 0;font-size:13px;">Ingen förändring i täckningen per strategi.</p>'
        strat_html = ('<tr><td style="padding:8px 24px;"><h3 style="margin:8px 0;font-size:16px;color:#1f3864;">Förändrad täckning per detection strategy</h3>'
                      + intro + body + "</td></tr>")

    # Prioriterade tekniker (data/priority_techniques.csv)
    prio = load_priority(args.priority) if args.priority else []
    pr = priority_changes(old, new, added, changed, removed, prio)
    prio_html = ""
    if pr:
        tname = lambda t: attack["techniques"].get(t, {}).get("name", "")
        def cell(x):
            rules = f'{x["before"]}&nbsp;→&nbsp;{x["after"]}' if x["before"] != x["after"] else str(x["after"])
            if x["after"] == 0:
                rules = f'<b style="color:#9b1c1c;">{rules}</b>'
            focus = "".join(f'<br><span style="font-size:11px;color:{"#9b1c1c" if n == 0 else "#616e7c"};">{e(s)} {e(tname(s))}: {n}</span>'
                            for s, n in x["focus_after"].items())
            return [e(x["rank"]), f'<b>{e(x["tech"])}</b> {e(tname(x["tech"]))}{focus}', rules,
                    f'<span style="color:#2f855a;">+{len(x["new"])}</span>' if x["new"] else "–",
                    f'<span style="color:#b7791f;">~{len(x["chg"])}</span>' if x["chg"] else "–",
                    f'<b style="color:#9b1c1c;">−{len(x["rem"])}</b>' if x["rem"] else "–"]
        moved = [x for x in pr if x["new"] or x["chg"] or x["rem"]]
        lead = (f"{len(moved)} av {len(pr)} prioriterade tekniker har förändrade regler." if moved
                else f"Inga förändrade regler för de {len(pr)} prioriterade teknikerna.")
        gaps = [x["tech"] for x in pr if x["after"] == 0] + [s for x in pr for s, n in x["focus_after"].items() if n == 0]
        if gaps:
            lead += " Utan regler: " + ", ".join(gaps) + "."
        detail = ""
        lst = sorted({id(r): r for x in moved for r in x["new"] + x["rem"]}.values(), key=sev_key)
        if lst:
            remkeys = {id(r) for x in pr for r in x["rem"]}
            rows = [[("<b style=\"color:#9b1c1c;\">Borttagen</b>" if id(r) in remkeys else '<span style="color:#2f855a;">Ny</span>'),
                     badge(sev(r)), title_link(r), e(", ".join(techs(r))), e(r.get("Source", ""))] for r in lst[:args.max_highlights]]
            detail = table(["", "Allvar", "Regel", "Teknik", "Källa"], rows)
            if len(lst) > args.max_highlights:
                detail += f'<p style="font-size:12px;color:#616e7c;margin:0;">…och {len(lst) - args.max_highlights} till.</p>'
        prio_html = (f'<tr><td style="padding:8px 24px;"><h3 style="margin:8px 0;font-size:16px;color:#1f3864;">Prioriterade tekniker ({len(pr)} st)</h3>'
                     f'<p style="margin:0 0 6px 0;font-size:13px;">{e(lead)}</p>'
                     + table(["#", "Teknik", "Regler", "Nya", "Ändrade", "Borttagna"], [cell(x) for x in pr]) + detail + "</td></tr>")

    # Vad du behöver göra: varje förändring får en åtgärd (lärdom från PromptIntel: severity -> handling)
    acts = ([(action_new(r), "Ny", r, []) for r in added] + [(action_changed(r, f), "Ändrad", r, f) for r, f in changed]
            + [("Granska i veckan", "Borttagen", r, []) for r in removed])
    count = {a: sum(1 for x in acts if x[0] == a) for a in ACTIONS}
    actions_html = ""
    if acts:
        actions_html = box("Vad du behöver göra", table(["Åtgärd", "Antal", "Gäller"],
                           [[action_badge(a), count[a], e(ACTION_HELP[a])] for a in ACTIONS if count[a]]))

    # Källor som inte gick att hämta (lärdom: säg när underlaget är ofullständigt)
    probs, as_of = source_problems(args.source_status, args.coverage_tactic, args.stale_hours,
                                   names={k: v[1] for k, v in tnames.items()}) if args.source_status else ([], "")
    warning_html = ""
    if probs:
        warning_html = box("Underlaget kan vara ofullständigt",
                           "".join(f'<p style="margin:0 0 4px 0;font-size:13px;">{e(x["text"])}</p>' for x in probs)
                           + '<p style="margin:4px 0 0 0;font-size:12px;color:#616e7c;">Att en regel inte syns här betyder alltså inte att den är oförändrad.</p>',
                           color="#9b1c1c", bg="#fdf2f2")

    # Viktigast först: högst --max-top punkter, i fallande vikt
    ai_rows = [r for r in added if is_ai(r)] + [r for r, f in changed if is_ai(r) and action_changed(r, f) != "Ingen åtgärd"]
    prio_rem = sorted({r.get("Title", "") for x in pr for r in x["rem"]})
    top = []
    if probs:   # detaljerna står i den röda rutan ovanför
        top.append(("<b>Ofullständigt underlag:</b> se rutan ovan.", "Ofullständigt underlag: " + " ".join(x["text"] for x in probs)))
    if lost:
        top.append((f'<b style="color:#9b1c1c;">Tappad täckning:</b> {e(", ".join(lost))} har inte längre någon regel.',
                    f"Tappad täckning: {', '.join(lost)} har inte längre någon regel."))
    if prio_rem:
        top.append((f"<b>Borttagna regler för prioriterade tekniker:</b> {e(', '.join(prio_rem[:3]))}{' m.fl.' if len(prio_rem) > 3 else ''}.",
                    f"Borttagna regler för prioriterade tekniker: {', '.join(prio_rem[:3])}{' m.fl.' if len(prio_rem) > 3 else ''}."))
    today = [x for x in acts if x[0] == "Agera i dag"]
    if today:
        names = [x[2].get("Title", "") for x in sorted(today, key=lambda x: sev_key(x[2]))[:3]]
        txt = (f"{len(today)} {'regel' if len(today) == 1 else 'regler'} med Critical/High att testa och aktivera"
               f"{': ' if len(today) == 1 else ', t.ex. '}{', '.join(names)}.")
        top.append((f"<b>Agera i dag:</b> {e(txt)}", f"Agera i dag: {txt}"))
    if ai_rows:
        ids = sorted({i for r in ai_rows for i, _ in atlas(r) if i.startswith("AML")})
        top.append((f"<b>AI-system:</b> {len(ai_rows)} {'ny eller ändrad regel' if len(ai_rows) == 1 else 'nya eller ändrade regler'} för AI-tjänster och agenter"
                     + (f" (MITRE ATLAS {e(', '.join(ids))})" if ids else "") + ".",
                     f"AI-system: {len(ai_rows)} {'ny eller ändrad regel' if len(ai_rows) == 1 else 'nya eller ändrade regler'} för AI-tjänster och agenter"
                     + (f" (MITRE ATLAS {', '.join(ids)})" if ids else "") + "."))
    if gained:
        top.append((f"<b>Ny täckning:</b> {e(', '.join(gained[:8]))}{' m.fl.' if len(gained) > 8 else ''}.",
                    f"Ny täckning: {', '.join(gained[:8])}{' m.fl.' if len(gained) > 8 else ''}."))
    if removed:
        txt = f"{len(removed)} {'regel finns' if len(removed) == 1 else 'regler finns'} inte längre i källan. Kontrollera om ni har {'den' if len(removed) == 1 else 'dem'} driftsatt{'' if len(removed) == 1 else 'a'}."
        top.append((f"<b>Borttagna:</b> {e(txt)}", f"Borttagna: {txt}"))
    if count["Ingen åtgärd"]:
        top.append((f"{count['Ingen åtgärd']} av {len(acts)} förändringar är bara metadata och kräver ingen åtgärd.",
                    f"{count['Ingen åtgärd']} av {len(acts)} förändringar är bara metadata och kräver ingen åtgärd."))
    if not top:
        top.append(("Inga förändringar som kräver åtgärd.", "Inga förändringar som kräver åtgärd."))
    top = top[:args.max_top]
    top_html = box("Viktigast först", '<ol style="margin:0;padding-left:20px;font-size:14px;line-height:1.5;">'
                   + "".join(f"<li>{h}</li>" for h, _ in top) + "</ol>")

    # Hela listan som bilaga (CSV). Över --full-list-limit förändringar visas bara summeringen i mailet.
    attach_rows = [{"Förändring": kind, "Åtgärd": a, "Allvar": sev(r), "Regel": r.get("Title", ""), "Källa": r.get("Source", ""),
                    "Taktik": ", ".join(tnames[t][1] for t in sorted(tactics_for(r, attack), key=order.index)),
                    "Tekniker": ", ".join(techs(r)), "ATLAS/IoPC": ", ".join(i for i, _ in atlas(r)),
                    "Ändring": "; ".join(f"{c}: {o or '-'} -> {nv or '-'}" for c, o, nv in f), "Länk": r.get("Source URL", "")}
                   for a, kind, r, f in sorted(acts, key=lambda x: (ACTIONS.index(x[0]), sev_key(x[2])))]
    full_in_mail = len(acts) <= args.full_list_limit

    # Per taktik
    sec = []
    for s in active:
        g = groups[s]
        tid, tname = tnames[s]
        part = f'<h2 style="margin:18px 0 6px 0;font-size:18px;color:#1f3864;border-bottom:2px solid #1f3864;padding-bottom:4px;">{e(tname)} <span style="font-size:12px;color:#616e7c;font-weight:normal;">{e(tid)}</span></h2>'
        if g["new"]:
            part += f'<h4 style="margin:8px 0 2px 0;font-size:14px;color:#2f855a;">Nya regler ({len(g["new"])})</h4>'
            part += table(["Allvar", "Regel", "Teknik", "Källa", "Loggkälla"],
                          [[badge(sev(r)), title_link(r), e(tech_text(r)), e(r.get("Source", "")), e(r.get("Platform / Log Source", ""))] for r in sorted(g["new"], key=sev_key)])
        if g["chg"]:
            part += f'<h4 style="margin:8px 0 2px 0;font-size:14px;color:#b7791f;">Ändrade regler ({len(g["chg"])})</h4>'
            part += table(["Allvar", "Regel", "Ändring"],
                          [[badge(sev(r)), title_link(r), "<br>".join(f"<b>{e(c)}</b>: <s style=\"color:#9b1c1c;\">{e(o or '–')}</s> → {e(n or '–')}" for c, o, n in f)] for r, f in sorted(g["chg"], key=lambda x: sev_key(x[0]))])
        if g["rem"]:
            part += f'<h4 style="margin:8px 0 2px 0;font-size:14px;color:#9b1c1c;">Borttagna regler ({len(g["rem"])})</h4>'
            part += table(["Allvar", "Regel", "Teknik", "Källa"],
                          [[badge(sev(r)), title_link(r), e(tech_text(r)), e(r.get("Source", ""))] for r in sorted(g["rem"], key=sev_key)])
        sec.append(part)
    if not full_in_mail:
        sec = [f'<p style="font-size:13px;">{len(acts)} förändringar är för många för att visas här. '
               f'Hela listan, med åtgärd per regel, finns i den bifogade CSV-filen. Summeringen per taktik står ovan.</p>']

    n = (len(added), len(changed), len(removed))
    period = args.period or f"Utskick {date.today().isoformat()}"
    subject = args.subject or f"Detektionsregler: {n[0]} nya, {n[1]} ändrade, {n[2]} borttagna ({period})"
    vals = dict(subject=e(subject), period=e(period), n_new=n[0], n_changed=n[1], n_removed=n[2],
                intro_extra=f'<p style="margin:0 0 12px 0;">{e(args.intro)}</p>' if args.intro else "",
                sheet_link=(f'<p style="margin:0 0 12px 0;">Täckning och prioriterade tekniker i dashboarden: '
                            f'<a href="{e(args.sheet_url)}" style="color:#1d4ed8;font-weight:bold;text-decoration:none;">Öppna arket i Google Sheets</a></p>'
                            if args.sheet_url else ""),
                summary_table=summary, warning=warning_html, top=top_html, actions=actions_html,
                as_of=e(f"Källorna senast hämtade {as_of}. " if as_of else ""), priority=prio_html, highlights=highlights, coverage=cov_html, strategy_coverage=strat_html, tactic_sections="".join(sec),
                old_name=e(", ".join(pathlib.Path(x).name for x in args.old)), new_name=e(", ".join(pathlib.Path(x).name for x in args.new)),
                attack_version=e(str(attack["version"])), signature=e(args.signature or ""))
    html_out = Template(pathlib.Path(args.template).read_text(encoding="utf-8")).safe_substitute(vals)

    # Textversion
    L = [subject, "=" * len(subject), "", f"Totalt {n[0]} nya, {n[1]} ändrade och {n[2]} borttagna regler.", ""]
    if args.intro: L += [args.intro, ""]
    L += ["## Viktigast först"] + [f"  {i}. {t}" for i, (_, t) in enumerate(top, 1)] + [""]
    if acts:
        L += ["## Vad du behöver göra"] + [f"  {a} ({count[a]}): {ACTION_HELP[a]}" for a in ACTIONS if count[a]] + [""]
    if args.sheet_url: L += [f"Dashboard (Google Sheets): {args.sheet_url}", ""]
    if pr:
        L += [f"## Prioriterade tekniker ({len(pr)} st)"]
        for x in pr:
            ch = " ".join(f"{sym}{len(x[k])}" for sym, k in (("+", "new"), ("~", "chg"), ("-", "rem")) if x[k])
            foc = "".join(f", {s}: {n}" for s, n in x["focus_after"].items())
            L.append(f"  {x['rank']}. {x['tech']} {attack['techniques'].get(x['tech'], {}).get('name', '')}: "
                     f"{x['before']} -> {x['after']} regler{foc}{(' (' + ch + ')') if ch else ''}")
        L.append("")
    if not full_in_mail:
        L += [f"{len(acts)} förändringar är för många för att listas här. Hela listan finns i den bifogade CSV-filen.", ""]
    for s in (active if full_in_mail else []):
        g = groups[s]
        L += [f"## {tnames[s][1]} {tnames[s][0]}".rstrip()]
        for r in sorted(g["new"], key=sev_key):
            L.append(f"  + [{sev(r) or '-'}] {r.get('Title','')} ({tech_text(r)}) {r.get('Source URL','')}")
        for r, f in sorted(g["chg"], key=lambda x: sev_key(x[0])):
            L.append(f"  ~ [{sev(r) or '-'}] {r.get('Title','')}: " + "; ".join(f"{c}: {o or '-'} -> {nv or '-'}" for c, o, nv in f))
        for r in sorted(g["rem"], key=sev_key):
            L.append(f"  - [{sev(r) or '-'}] {r.get('Title','')} ({tech_text(r)})")
        L.append("")
    if gained: L.append("Ny täckning: " + ", ".join(gained))
    if lost: L.append("Tappad täckning: " + ", ".join(lost))
    if st_totals:
        L += ["", "## Täckning per detection strategy"]
        L += [f"{t}: {a} av {tot} strategier har regler (före: {b}), {an} av {atot} analyser/plattformar (före: {ab})."
              for t, b, a, tot, ab, an, atot in st_totals]
        for r in st_rows:
            plats = " ".join([f"+{p}" for p in r["gained"]] + [f"-{p}" for p in r["lost"]])
            L.append(f"  {r['status']}: {r['det']} {r['name']} ({r['techs']}) regler {r['before']} -> {r['after']} {plats}".rstrip())
        if not st_rows:
            L.append("  Ingen förändring.")
    if as_of: L += ["", f"Källorna senast hämtade {as_of}."]
    if args.signature: L += ["", args.signature]
    summary_data = dict(
        date=date.today().isoformat(), period=period, subject=subject, new=n[0], changed=n[1], removed=n[2], as_of=as_of,
        warnings=[x["text"] for x in probs], top=[t for _, t in top],
        actions=[dict(action=a, count=count[a], help=ACTION_HELP[a]) for a in ACTIONS if count[a]],
        tactics=[dict(id=tnames[s][0], name=tnames[s][1], new=len(groups[s]["new"]), changed=len(groups[s]["chg"]),
                      removed=len(groups[s]["rem"])) for s in active],
        gained=gained, lost=lost)
    return subject, html_out, "\n".join(L) + "\n", n, attach_rows, summary_data


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("files", nargs="+", metavar="CSV",
                   help="par av CSV:er: GAMMAL NY [GAMMAL2 NY2 ...], ett par per taktik")
    p.add_argument("--out", required=True, help="filnamn utan ändelse, t.ex. utskick/2026-11-29")
    p.add_argument("--period", help='t.ex. "Vecka 48, 2026"')
    p.add_argument("--subject")
    p.add_argument("--intro", help="extra stycke överst i mailet")
    p.add_argument("--signature", default="Med vänlig hälsning, Adam Fem Sju", help="avslutning/avsändare i sidfoten")
    p.add_argument("--to", default="", help="mottagare i .eml (kommaseparerat)")
    p.add_argument("--from", dest="sender", default="")
    p.add_argument("--max-highlights", type=int, default=15)
    p.add_argument("--max-top", type=int, default=10, help="högst så många punkter under Viktigast först")
    p.add_argument("--full-list-limit", type=int, default=300,
                   help="fler förändringar än så listas bara i den bifogade CSV:n, inte per taktik i mailet")
    p.add_argument("--source-status", default=str(SOURCE_STATUS),
                   help="statusfil från update_detections.py (tom sträng stänger av varningen)")
    p.add_argument("--summary-json", help="skriv även sammanfattningen (viktigast först, åtgärder, antal per taktik) som JSON hit")
    p.add_argument("--stale-hours", type=int, default=36, help="varna om en källa inte hämtats på så här många timmar")
    p.add_argument("--template", default=str(ROOT / "templates" / "change_email.html"))
    p.add_argument("--attack", default=str(ROOT / "data" / "attack_enterprise.json"))
    p.add_argument("--sheet-url", default=SHEET_URL, help="länk till dashboard-arket (tom sträng tar bort länken)")
    p.add_argument("--priority", default=str(PRIORITY_CSV),
                   help="lista över prioriterade tekniker (tom sträng stänger av sektionen)")
    p.add_argument("--coverage-tactic", action="append",
                   help="taktik (short name) för täckning per detection strategy; kan anges flera gånger (standard: taktikerna i CSV-namnen)")
    p.add_argument("--exclude-source", action="append", default=[], metavar="SOURCE",
                   help='utelämna regler från en källa, t.ex. "ThreatDefence Agentic"; kan anges flera gånger')
    args = p.parse_args()
    if len(args.files) % 2:
        p.error("ange CSV:erna parvis: GAMMAL NY [GAMMAL2 NY2 ...]")
    args.old, args.new = args.files[0::2], args.files[1::2]
    attack = json.loads(pathlib.Path(args.attack).read_text(encoding="utf-8"))
    if not args.coverage_tactic:
        # Taktik ur filnamnet "... Detection Rules - <Taktik>.csv", annars Command and Control.
        by_name = {t["name"].lower(): t["short"] for t in attack["tactics"]}
        args.coverage_tactic = []
        for f in args.new:
            m = re.search(r" - ([^-]+)\.csv$", pathlib.Path(f).name)
            short = by_name.get(m.group(1).strip().lower()) if m else None
            if short and short not in args.coverage_tactic:
                args.coverage_tactic.append(short)
        args.coverage_tactic = args.coverage_tactic or ["command-and-control"]
    skip = {x.strip() for x in args.exclude_source}
    keep = lambda rows: {k: r for k, r in rows.items() if k[0] not in skip}
    subject, h, t, n, attach_rows, summary_data = build(keep(load(*args.old)), keep(load(*args.new)), attack, args)
    if args.summary_json:
        # Bara sammanfattningen (ingen fullständig regellista), för publicering på AOF-Trackers webbplats.
        sj = pathlib.Path(args.summary_json); sj.parent.mkdir(parents=True, exist_ok=True)
        sj.write_text(json.dumps(summary_data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    out = pathlib.Path(args.out); out.parent.mkdir(parents=True, exist_ok=True)
    out.with_suffix(".html").write_text(h, encoding="utf-8")
    out.with_suffix(".txt").write_text(t, encoding="utf-8")
    import io
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=["Förändring", "Åtgärd", "Allvar", "Regel", "Källa", "Taktik", "Tekniker", "ATLAS/IoPC", "Ändring", "Länk"],
                       lineterminator="\r\n")
    w.writeheader(); w.writerows(attach_rows)
    csv_bytes = ("\ufeff" + buf.getvalue()).encode("utf-8")   # BOM så att Excel läser åäö rätt
    csv_path = out.parent / f"{out.name}-alla.csv"
    csv_path.write_bytes(csv_bytes)
    m = EmailMessage(); m["Subject"] = subject; m["Date"] = formatdate(localtime=True)
    if args.to: m["To"] = args.to
    if args.sender: m["From"] = args.sender
    m["X-Unsent"] = "1"   # öppnas som utkast i Outlook
    m.set_content(t); m.add_alternative(h, subtype="html")
    if attach_rows:
        m.add_attachment(csv_bytes, maintype="text", subtype="csv", filename=csv_path.name)
    out.with_suffix(".eml").write_bytes(bytes(m))
    print(f"{subject}\n-> {out}.html / .txt / .eml / {csv_path.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
