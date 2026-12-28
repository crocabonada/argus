"""ARGUS — agent d'enumeració amb IA. Punt d'entrada CLI."""
import argparse


def main() -> None:
    p = argparse.ArgumentParser(description="ARGUS — agent d'enumeració amb IA")
    p.add_argument("target", help="domini o IP a enumerar")
    p.add_argument(
        "--active",
        action="store_true",
        help="habilita escaneig actiu (només objectius autoritzats a targets/authorized.txt)",
    )
    p.add_argument(
        "--provider",
        default="anthropic",
        choices=["anthropic", "openai", "ollama"],
        help="proveïdor LLM del cervell",
    )
    args = p.parse_args()

    # TODO Capa 0: invocar el bucle agèntic (argus.brain.run)
    print(f"[ARGUS] objectiu={args.target} actiu={args.active} provider={args.provider}")
    print("Encara no implementat (Capa 0 en desenvolupament).")


if __name__ == "__main__":
    main()
