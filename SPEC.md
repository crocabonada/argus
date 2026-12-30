# ARGUS — Agent d'enumeració amb IA (spec v0)

> Projecte **solo**. Pràctica del màster (Evolve), entrega **31/01/2027** via Google Classroom. API: **Gemini**. Repo: **públic**.

## 1. Què és
Un agent que, donat un objectiu (**domini** o **IP autoritzada**), fa recon **raonant**: planifica, executa una eina, **llegeix el resultat, decideix el següent pas**, evita rabbit holes i entrega un **informe prioritzat**. No és "un script amb IA a sobre": és **una IA que fa recon**.

És, alhora, el **Mòdul 1** de l'objectiu a llarg termini (un agent que fa pentests sols). Per això es dissenya com a mòdul endollable, no com a monòlit.

## 2. Principi de disseny (el que no es negocia)
- **El valor és el CERVELL** (orquestrador LLM), no les eines. Les eines ja existeixen (nmap, dns...); la gràcia és qui les coordina i raona.
- **Interfície neta:** entrada = objectiu → sortida = **JSON estructurat + informe Markdown**. Així demà s'endolla a l'orquestrador final sense reescriure'l.
- **LLM agnòstic:** capa fina; proveïdor via variable d'entorn. Avui només hi ha `gemini`; Anthropic i Ollama són opcions futures.
- **Entrega per capes:** sempre hi ha una versió que corre. L'ambició va a la profunditat (el raonament), no a l'amplada (afegir 15 fonts).

## 3. Arquitectura
```
argus/
  cli.py            # punt d'entrada (CLI)
  brain/            # orquestrador: bucle plan -> act -> observe -> decide, estat, memòria, checkpoints
  llm/              # capa agnòstica (avui: gemini)
  tools/            # wrappers d'eines: input -> output estructurat (dict). Una funció per eina.
  scope.py          # comprova targets/authorized.txt abans de cada ordre activa
  vulns.py          # vulnerabilitats conegudes (NVD) de les versions trobades
  findings.py       # regles fixes: observacions -> troballes amb severitat
  report/           # genera JSON + informe Markdown
  targets/          # fitxer d'objectius AUTORITZATS per a l'escaneig actiu
```
- **brain:** el bucle. L'LLM rep l'estat (què s'ha trobat) i decideix la propera acció d'una llista d'eines disponibles. Para quan no hi ha més passos útils o arriba a un límit.
- **tools (MVP passiu):** `dns` (registres A/MX/NS/TXT), `subdomains` (fonts públiques), `http_fingerprint` (capçaleres, tecnologies), `email_auth` (SPF/DMARC) → **reaprofitar la lògica de `ESCANER/escaner.py`**.
- **tools (capa 1, actiu):** `port_scan`, `service_scan` i `http_port`, amb nmap i curl dins una màquina Linux aïllada, per SSH. El bucle i la clau de l'LLM queden fora de la VM.

## 4. Contracte de sortida (JSON)
```json
{
  "target": "exemple.com",
  "timestamp": "2027-01-05T12:00:00Z",
  "scope": "passive",
  "findings": [{"severity": "medium", "title": "Sense DMARC", "value": "...", "note": "...", "source": "email_auth"}],
  "summary": "<text raonat per l'LLM>",
  "next_steps": ["<suggeriment de l'LLM>"],
  "llm_error": null,
  "stopped": null,
  "observations": ["<sortida crua de cada eina>"]
}
```
També inclou `services` (port, protocol, servei, versió, CPE) i `steps` (eina, arguments, motiu i qui ho ha decidit: `IA` o `regla`).

## 5. Regles de contenció i legal (dures)
- **Passiu:** contra qualsevol objectiu (només info pública).
- **Actiu** (nmap/enum): **NOMÉS** dominis/IP **teus o autoritzats** (CTF, labs propis). Requereix flag explícit `--active` + que l'objectiu estigui a `targets/authorized.txt`. Idealment, executar dins una **VM aïllada**.
- Mai contra tercers sense permís escrit.
- **Claus en variables d'entorn, mai al repo.** `.gitignore` per a `.env` i `targets/`.

## 6. Pla per capes
| Capa | Què | Fita |
|---|---|---|
| **0 — MVP** | Bucle agèntic sobre **un domini**, 2-3 eines passives, JSON + informe raonat. *Prova que el cervell va.* | ~5 gen |
| **1** | Objectiu **IP/host** + **nmap actiu** contingut | ~12 gen |
| **2** | Memòria entre passos, més eines, **checkpoints humans** (l'agent proposa, tu aproves) | ~19 gen |
| **3 — opcional** | Dashboard **web** pel vídeo + desplegament **Hetzner** | ~26 gen |
| **Final** | Docs (informe + README) + **vídeo demo** | abans 31 gen |

## 7. Stack
Python 3.12, `dnspython` i `requests`. Gemini es crida per REST, sense SDK. La resta de llibreries s'afegiran quan una eina les necessiti.

## 8. Lliurables de la pràctica
ZIP (codi + instruccions) · repo GitHub · informe de documentació (idea, objectius, tecnologies, ús) · vídeo demo. Desplegament opcional.

## 9. Decisions tancades
- Nom: **ARGUS**.
- API: **Gemini** (nivell gratuït), àlies `gemini-flash-lite-latest`.
- Repo GitHub: **públic** (mateix compte que ctf-writeups; claus sempre fora del repo).
