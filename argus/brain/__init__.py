"""Cervell: bucle agèntic (Capa 0). L'LLM decideix quina eina executar."""
import datetime
import json
import re

from argus import findings, llm, tools


def _extract_json(text):
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except Exception:
        return None


def _run_tool(name, target):
    try:
        return tools.TOOLS[name]["fn"](target)
    except Exception as e:  # una eina que peta no pot tombar tot el recon
        return {"tool": name, "target": target, "tool_error": f"{type(e).__name__}: {e}"}


def run(target, provider=None, max_steps=6):
    started = datetime.datetime.now(datetime.timezone.utc)
    observations = []
    done = []
    llm_error = None  # si l'LLM cau, s'acaba el recon sense ell i es diu a l'informe
    descripcions = "\n".join(f"- {n}: {t['desc']}" for n, t in tools.TOOLS.items())

    for _ in range(max_steps):
        remaining = [n for n in tools.TOOLS if n not in done]
        if not remaining:
            break
        decision = {}
        if not llm_error:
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
            try:
                decision = _extract_json(llm.ask(prompt, provider)) or {}
            except llm.LLMError as e:
                llm_error = str(e)
        if decision.get("accio") == "fi" and observations:
            break  # només pot parar si ja ha recollit alguna cosa
        name = decision.get("eina")
        if name not in remaining:
            name = remaining[0]  # fallback: primera eina pendent
        observations.append(_run_tool(name, target))
        done.append(name)

    found = findings.extract(observations)
    summary, next_steps = "", []
    if not llm_error:
        summary_prompt = (
            f"Objectiu: {target}. Dades recollides en el reconeixement passiu:\n"
            f"{json.dumps(observations, ensure_ascii=False, indent=2)}\n\n"
            f"Troballes ja prioritzades (no en canviïs la severitat ni n'inventis de noves):\n"
            f"{json.dumps(found, ensure_ascii=False, indent=2)}\n\n"
            "Els camps d'errors volen dir que no s'ha pogut comprovar, no que falti.\n"
            "Fes un resum en català (3-6 frases) del que s'ha trobat i la seva "
            "rellevància de seguretat, i una llista de propers passos recomanats.\n"
            'Respon NOMÉS amb JSON: {"resum":"...","propers_passos":["...","..."]}.'
        )
        try:
            for _ in range(2):  # de tant en tant el JSON arriba malformat
                final = _extract_json(llm.ask(summary_prompt, provider))
                if final:
                    break
            if not final or not final.get("resum"):
                raise llm.LLMError("resum en un format no vàlid")
            summary = final["resum"]
            steps = final.get("propers_passos")
            next_steps = steps if isinstance(steps, list) else []
        except llm.LLMError as e:
            llm_error = str(e)

    return {
        "target": target,
        "timestamp": started.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scope": "passive",
        "findings": found,
        "summary": summary or f"Resum no disponible ({llm_error}). Les dades i les troballes són vàlides.",
        "next_steps": next_steps,
        "llm_error": llm_error,
        "observations": observations,
    }
