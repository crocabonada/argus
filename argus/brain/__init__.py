"""Cervell: bucle agèntic (Capa 0). L'LLM decideix quina eina executar."""
import json
import re

from argus import tools
from argus import llm


def _extract_json(text):
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except Exception:
        return None


def run(target, provider=None, max_steps=6):
    observations = []
    done = []
    descripcions = "\n".join(f"- {n}: {t['desc']}" for n, t in tools.TOOLS.items())

    for _ in range(max_steps):
        remaining = [n for n in tools.TOOLS if n not in done]
        if not remaining:
            break
        prompt = (
            f"Ets un agent de reconeixement passiu. Objectiu: {target}.\n"
            f"Eines encara no usades: {remaining}\n"
            f"Descripció de les eines:\n{descripcions}\n\n"
            f"Observacions fins ara:\n"
            f"{json.dumps(observations, ensure_ascii=False, indent=2) if observations else 'cap'}\n\n"
            "Decideix la SEGÜENT eina a executar per aprendre més de l'objectiu, "
            "o digues que ja n'hi ha prou.\n"
            'Respon NOMÉS amb JSON: {"accio":"eina","eina":"<nom>"} o {"accio":"fi"}.'
        )
        decision = _extract_json(llm.ask(prompt, provider)) or {}
        if decision.get("accio") == "fi" and observations:
            break  # només pot parar si ja ha recollit alguna cosa
        name = decision.get("eina")
        if name not in tools.TOOLS or name in done:
            name = remaining[0]  # fallback: primera eina pendent
        observations.append(tools.TOOLS[name]["fn"](target))
        done.append(name)

    summary_prompt = (
        f"Objectiu: {target}. Dades recollides en el reconeixement passiu:\n"
        f"{json.dumps(observations, ensure_ascii=False, indent=2)}\n\n"
        "Fes un resum en català (3-6 frases) del que s'ha trobat i la seva "
        "rellevància de seguretat, i una llista de propers passos recomanats.\n"
        'Respon NOMÉS amb JSON: {"resum":"...","propers_passos":["...","..."]}.'
    )
    resp = llm.ask(summary_prompt, provider)
    final = _extract_json(resp) or {}
    return {
        "target": target,
        "observations": observations,
        "summary": final.get("resum") or resp.strip(),
        "next_steps": final.get("propers_passos", []),
    }
