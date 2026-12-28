"""ARGUS — agent d'enumeració amb IA. Punt d'entrada CLI."""
import argparse
import ipaddress
import re

from argus.brain import run as brain_run
from argus import llm, report, scope
from argus.tools import active


# Etiquetes de lletres, xifres i guions. El nom també va al fitxer de l'informe.
DOMAIN = re.compile(r"(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]")


def target(value):
    """Un domini o una IPv4."""
    value = value.strip().lower().rstrip(".")
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        pass
    if not DOMAIN.fullmatch(value):
        raise argparse.ArgumentTypeError(f"'{value}' no és un domini ni una IPv4 (exemple: exemple.com, sense https://)")
    return value


def main() -> None:
    p = argparse.ArgumentParser(description="ARGUS — agent d'enumeració amb IA")
    p.add_argument("target", type=target, help="domini (passiu) o IPv4 autoritzada (amb --active)")
    p.add_argument("--active", action="store_true",
                   help="escaneig amb nmap d'una IP de targets/authorized.txt")
    p.add_argument("--provider", default=None,
                   choices=["gemini"],
                   help="proveïdor LLM del cervell (per defecte: el de .env)")
    args = p.parse_args()

    is_ip = args.target.replace(".", "").isdigit()
    if is_ip != args.active:
        p.error("una IP necessita --active" if is_ip else "--active només accepta una IPv4")
    if args.active:
        llm.load_env()
        try:
            scope.require(args.target)
            active.ssh_command()
        except (scope.NotAuthorized, active.ToolError) as e:
            p.error(str(e))

    print(f"[ARGUS] Enumerant {args.target} ({'actiu' if args.active else 'passiu'})...\n")
    result = brain_run(args.target, provider=args.provider, active=args.active)
    jpath, mpath = report.save(result)

    print(result["summary"] or "(sense resum)")
    print()
    for f in result["findings"]:
        print(f"  [{f['severity']}] {f['title']}")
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
