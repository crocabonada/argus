"""Comprovacions mínimes del cervell, sense xarxa.

    .venv\\Scripts\\python.exe tests\\test_brain.py
"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from argus import brain, llm, report, tools


def peta(target):
    raise ValueError("boom")


def llm_caigut(prompt, provider=None):
    raise llm.LLMError("Gemini: HTTP 503")


def main():
    tools.TOOLS.clear()
    tools.TOOLS["fake"] = {"fn": lambda t: {"tool": "fake", "target": t}, "desc": "x"}
    tools.TOOLS["peta"] = {"fn": peta, "desc": "x"}

    llm.ask = lambda prompt, provider=None: '{"accio":"fi"}'
    r = brain.run("exemple.com", max_steps=3)
    assert len(r["observations"]) == 1, "ha de recollir una dada abans de poder parar"

    llm.ask = llm_caigut
    r = brain.run("exemple.com")
    assert len(r["observations"]) == 2, "si l'LLM cau, el recon ha de continuar"
    assert "503" in r["summary"] and r["llm_error"]
    assert "boom" in report.render_md(r), "l'error d'una eina ha de sortir a l'informe"

    respostes = ['{"accio":"eina","eina":"fake"}', '{"accio":"fi"}', '{"resum": "tallat', '{"resum":"bo"}']
    llm.ask = lambda prompt, provider=None: respostes.pop(0)
    assert brain.run("exemple.com")["summary"] == "bo", "un JSON malformat es torna a demanar"
    print("OK: cervell")


if __name__ == "__main__":
    main()
