# Mailmall: förändringar i övervakningsunderlaget

Skapar ett mail som sammanfattar vad som ändrats i regel-CSV:n sedan förra utskicket,
sorterat efter taktik i MITRE ATT&CK.

## Användning

```bash
# jämför förra versionen (från git) med den nuvarande
git show HEAD~1:"MITRE ATT&CK Detection Rules - Command and Control.csv" > /tmp/gammal.csv
python3 scripts/change_email.py /tmp/gammal.csv "MITRE ATT&CK Detection Rules - Command and Control.csv" \
  --out utskick/2026-11-29 --period "Vecka 48, 2026" \
  --to "mottagare@example.com"
```

Flera taktiker i samma mail: ange CSV:erna parvis (gammal, ny) per taktik.

```bash
for t in "Command and Control" "Initial Access"; do
  git show HEAD~1:"MITRE ATT&CK Detection Rules - $t.csv" > "/tmp/gammal - $t.csv" 2>/dev/null || true
done
python3 scripts/change_email.py \
  "/tmp/gammal - Command and Control.csv" "MITRE ATT&CK Detection Rules - Command and Control.csv" \
  "/tmp/gammal - Initial Access.csv" "MITRE ATT&CK Detection Rules - Initial Access.csv" \
  --out utskick/2026-12-03
```

En gammal CSV som saknas räknas som tom. Regler från en viss källa kan utelämnas med
`--exclude-source "ThreatDefence Agentic"` (kan anges flera gånger). Täckningen per detection strategy visas för
taktikerna i CSV-namnen (eller de som anges med `--coverage-tactic`).

Ger `utskick/2026-11-29.html`, `.txt` och `.eml`. `.eml` öppnas som utkast i Outlook/Apple Mail
med både HTML- och textdel, redo att skickas.

## Innehåll i mailet

1. **Underlaget kan vara ofullständigt** (röd ruta, bara när det behövs): regelkällor som inte gick att hämta vid
   senaste körningen, eller som inte hämtats på `--stale-hours` timmar (standard 36). Läses ur
   `data/source_status.json`, som `scripts/update_detections.py` skriver per källa och taktik. Saknas filen säger
   rutan det, eftersom ett okänt läge inte är samma sak som ett komplett underlag. Stäng av med `--source-status ""`.
1. **Viktigast först**: högst `--max-top` punkter (standard 10) i fallande vikt: ofullständigt underlag, tappad
   täckning, borttagna regler för prioriterade tekniker, regler att agera på i dag, AI-relaterade regler, ny täckning,
   borttagna regler och hur många förändringar som bara är metadata.
1. **Vad du behöver göra**: varje förändring får en åtgärd utifrån allvarlighetsgrad och typ av ändring:
   - *Agera i dag*: nya Critical/High, eller höjd till Critical/High.
   - *Granska i veckan*: nya Medium eller utan allvarlighetsgrad, ändrad titel, teknik eller allvar, samt borttagna regler.
   - *Logga*: nya Low/Info.
   - *Ingen åtgärd*: bara metadata (datum, loggkälla, ID-format, länk).
1. Länk till dashboard-arket i Google Sheets (ändra med `--sheet-url`, ta bort med `--sheet-url ""`).
1. Summering per taktik: antal nya, ändrade och borttagna regler.
1. Prioriterade tekniker (topp 20 plus tekniker som agentiska AI-ramverk använder, från `data/priority_techniques.csv`): regler före → efter per teknik och fokus-subteknik, antal nya/ändrade/borttagna, tekniker utan regler och en lista över nya och borttagna regler för dem. Stäng av med `--priority ""`.
2. Att uppmärksamma: nya regler med allvarlighetsgrad Critical/High.
3. Förändrad täckning: tekniker som fått sin första regel, eller tappat sin sista.
4. Förändrad täckning per detection strategy (ATT&CK DET/AN): antal strategier och analyser med regler före/efter, och vilka strategier eller plattformar som fått sin första regel eller tappat sin sista. Räknas med `scripts/attack_mapping.py` för båda versionerna, så även en gammal CSV utan mappningskolumner fungerar. Taktik väljs med `--coverage-tactic` (standard `command-and-control`).
5. En sektion per taktik (i ATT&CK-ordning) med nya, ändrade (fält: gammalt → nytt) och borttagna regler, med länk till källregeln.
   Fler än `--full-list-limit` förändringar (standard 300) listas inte per taktik i mailet, bara i bilagan.
6. **Bilaga** `<namn>-alla.csv`: alla förändringar med åtgärd, allvar, taktik, tekniker, ATLAS/IoPC, ändrade fält och länk.
   Skrivs bredvid mailet och bifogas i `.eml`.

## Sammanfattning på webbplatsen

`--summary-json <fil>` skriver bara sammanfattningen (viktigast först, åtgärder, varningar och antal per taktik,
ingen regellista) som JSON. Workflowen gör det varje dag till `dashboard/sammanfattning.json`, jämfört med förra
commiten, och AOF-Tracker visar den på sidan med regeländringar.

## AI-relaterade regler (MITRE ATLAS)

Regler för AI-tjänster och agenter (loggkälla GenAI eller titel med t.ex. prompt injection, LLM, MCP, Bedrock) får
ATLAS-ID:n utifrån titeln, och IoPC-ID:n från [PromptIntels taxonomi](https://promptintel.securitybreak.io/taxonomy)
där det finns en direkt motsvarighet (t.ex. `AML.T0051.000` / `IOPC-T1.001` för direkt prompt injection). Saknar
regeln en giltig ATT&CK-teknik hamnar den under *AI-system (MITRE ATLAS)* i stället för *Saknar giltig teknik-ID*.
Mappningen är en heuristik på titeln och står i `ATLAS_MAP` i `scripts/change_email.py`.

## Hur jämförelsen görs

- Nyckel: `Source` + `Rule ID`. Om ett ID bytts men `Source URL` är samma räknas det som en ändring, inte som borttagen + ny.
- `Ingested At` och mappningskolumnerna (DET/AN m.fl.) ignoreras.
- Taktik hämtas från teknik-ID:na i `Technique IDs` via `data/attack_enterprise.json`. En regel visas under varje taktik dess tekniker hör till.

## Anpassa

- Text och layout: `templates/change_email.html` (platshållare `$namn`).
- Ny ATT&CK-version: `python3 scripts/update_attack_data.py`.
