# ARGUS

Agent d'enumeració amb IA. Donat un objectiu (domini o IP autoritzada), **raona** quins passos de recon fer, executa les eines, llegeix els resultats i entrega un **informe prioritzat**. No és un script que crida eines: és una IA que fa recon.

Forma part d'un projecte més gran (un agent que fa pentests de forma autònoma); ARGUS n'és el **mòdul d'enumeració**.

> Estat: **en desenvolupament** (Capa 0 — MVP). Vegeu [SPEC.md](SPEC.md) per a l'arquitectura i el pla.

## Instal·lació

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
pip install -r requirements.txt
```

Copia `.env.example` a `.env` i posa-hi la teva clau d'Anthropic:

```
ANTHROPIC_API_KEY=...
```

## Ús

```bash
python cli.py exemple.com                 # recon passiu
python cli.py 10.10.10.10 --active        # amb escaneig actiu (només objectius autoritzats)
```

## ⚠️ Avís legal

L'escaneig **actiu** (nmap i enumeració de serveis) només es pot executar contra **dominis o màquines teves o amb autorització explícita** (CTF, labs propis). L'objectiu ha d'estar llistat a `targets/authorized.txt`. Fer-ho contra sistemes de tercers sense permís és il·legal.
