"""Comprovació mínima: el cervell mai conclou sense haver recollit cap dada.

Executa-la amb el python del venv des de l'arrel del projecte:
    .venv\\Scripts\\python.exe tests\\test_brain.py
"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from argus import brain, llm, tools


def main():
    # L'LLM sempre vol parar immediatament.
    llm.ask = lambda prompt, provider=None: '{"accio":"fi"}'
    # Eina falsa, sense xarxa.
    tools.TOOLS.clear()
    tools.TOOLS["fake"] = {"fn": lambda t: {"tool": "fake", "target": t}, "desc": "x"}

    r = brain.run("exemple.com", max_steps=3)
    assert len(r["observations"]) >= 1, "el cervell ha conclòs sense dades!"
    print("OK: el cervell sempre recull alguna cosa abans de concloure")


if __name__ == "__main__":
    main()
