"""Informe: JSON estructurat + Markdown llegible."""
import os
import json
import datetime


def save(result, outdir="out"):
    os.makedirs(outdir, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    base = os.path.join(outdir, f"{result['target']}_{ts}")
    with open(base + ".json", "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    with open(base + ".md", "w", encoding="utf-8") as f:
        f.write(render_md(result))
    return base + ".json", base + ".md"


def _cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_md(result):
    lines = [f"# Informe de recon — {result['target']}", "",
             f"Data: {result['timestamp']} · Abast: {result['scope']}", "",
             "## Resum", result.get("summary", ""), "",
             "## Troballes"]
    if result["findings"]:
        lines += ["| Severitat | Troballa | Evidència | Per què importa |",
                  "|---|---|---|---|"]
        lines += [f"| {f['severity']} | {_cell(f['title'])} | {_cell(f['value'])} | {_cell(f['note'])} |"
                  for f in result["findings"]]
    else:
        lines.append("Cap troballa amb les comprovacions fetes.")

    if result["services"]:
        lines += ["", "## Serveis", "| Port | Servei | Versió |", "|---|---|---|"]
        lines += [f"| {s['port']}/{s['proto']} | {_cell(s['service'])}{'' if s['confirmed'] else ' (sense confirmar)'} | {_cell(s['version'])} |"
                  for s in result["services"]]

    webs = [o for o in result["observations"] if o.get("url")]
    if webs:
        lines += ["", "## Webs visitades", "| Adreça | Estat | Acaba a | Títol |", "|---|---|---|---|"]
        lines += [f"| {_cell(o.get('host') or o['url'])} | {o['status']} | {_cell(o.get('redirect') or o['url'])}"
                  f"{' (extern)' if o.get('external') else ''} | {_cell(o.get('title', ''))} |" for o in webs]

    lines += ["", "## Camí seguit", "| Pas | Eina | Paràmetres | Qui ho decideix | Motiu |", "|---|---|---|---|---|"]
    lines += [f"| {i} | {s['eina']} | {_cell(json.dumps(s['args'], ensure_ascii=False))} | {s['origen']} | {_cell(s['motiu'])} |"
              for i, s in enumerate(result["steps"], 1)]

    pendents = [f"- {o['tool']} {o.get('host') or ''} ({k}): {v}" for o in result["observations"]
                for k, v in o.get("errors", {}).items()]
    pendents += [f"- {o['tool']}: {o['tool_error']}" for o in result["observations"]
                 if "tool_error" in o]
    if result["stopped"]:
        pendents.append(f"- Recon aturat abans d'acabar: {result['stopped']}")
    if pendents:
        lines += ["", "## No s'ha pogut comprovar", *pendents]

    lines += ["", "## Dades recollides"]
    for obs in result["observations"]:
        lines += [f"### {obs.get('tool')}", "```json",
                  json.dumps(obs, ensure_ascii=False, indent=2), "```", ""]
    lines.append("## Propers passos")
    lines += [f"- {s}" for s in result.get("next_steps", [])]
    return "\n".join(lines) + "\n"
