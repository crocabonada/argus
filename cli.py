"""ARGUS — agent d'enumeració amb IA. Punt d'entrada CLI."""
import argparse

from argus.brain import run as brain_run
from argus import report


def main() -> None:
    p = argparse.ArgumentParser(description="ARGUS — agent d'enumeració amb IA")
    p.add_argument("target", help="domini a enumerar (Capa 0: només passiu)")
    p.add_argument("--active", action="store_true",
                   help="escaneig actiu (encara no implementat; Capa 1)")
    p.add_argument("--provider", default=None,
                   choices=["gemini", "anthropic", "openai", "ollama"],
                   help="proveïdor LLM del cervell (per defecte: el de .env)")
    args = p.parse_args()

    if args.active:
        print("[avís] L'escaneig actiu encara no està implementat (Capa 1). Executo només passiu.\n")

    print(f"[ARGUS] Enumerant {args.target} (passiu)...\n")
    result = brain_run(args.target, provider=args.provider)
    jpath, mpath = report.save(result)

    print(result["summary"] or "(sense resum)")
    print()
    if result["next_steps"]:
        print("Propers passos:")
        for s in result["next_steps"]:
            print(f"  - {s}")
        print()
    print(f"Informe JSON: {jpath}")
    print(f"Informe MD:   {mpath}")


if __name__ == "__main__":
    main()
