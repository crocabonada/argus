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


def render_md(result):
    lines = [f"# Informe de recon — {result['target']}", "",
             "## Resum", result.get("summary", ""), "",
             "## Dades recollides"]
    for obs in result["observations"]:
        lines += [f"### {obs.get('tool')}", "```json",
                  json.dumps(obs, ensure_ascii=False, indent=2), "```", ""]
    lines.append("## Propers passos")
    lines += [f"- {s}" for s in result.get("next_steps", [])]
    return "\n".join(lines) + "\n"
