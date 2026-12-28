# ARGUS

Agent d'enumeració amb IA. Donat un objectiu (domini o IP autoritzada), **raona** quins passos de recon fer, executa les eines, llegeix els resultats i entrega un **informe prioritzat**. No és un script que crida eines: és una IA que fa recon.

Forma part d'un projecte més gran (un agent que fa pentests de forma autònoma); ARGUS n'és el **mòdul d'enumeració**.

> Estat: **en desenvolupament** (Capa 0 — MVP: recon passiu d'un domini). Vegeu [SPEC.md](SPEC.md) per a l'arquitectura i el pla.

## Instal·lació

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
pip install -r requirements.txt
```

Copia `.env.example` a `.env` i posa-hi la teva clau de Gemini (gratuïta a [Google AI Studio](https://aistudio.google.com/apikey)):

```
GEMINI_API_KEY=...
```

## Ús

```bash
python cli.py exemple.com
```

L'escaneig actiu (`--active`, IP i nmap) arribarà a la Capa 1.

## Què fa

1. L'LLM tria la següent eina segons el que ja s'ha trobat: `dns`, `http_fingerprint` o `email_auth`.
2. Regles fixes ([argus/findings.py](argus/findings.py)) converteixen les dades en troballes `high`, `medium`, `low` o `info`. La severitat no la decideix l'LLM.
3. L'LLM redacta el resum i els propers passos.

L'informe es desa a `out/` en JSON i Markdown. El que no s'ha pogut comprovar (per exemple, per un timeout) surt en un apartat propi i no compta com a troballa. Si l'LLM no respon, el recon acaba igualment i l'informe ho indica.

El recon "passiu" consulta el DNS públic i fa una visita web normal a l'objectiu; no escaneja ports. Les dades recollides s'envien a l'API de Gemini.

## Tests

```bash
python tests/test_brain.py
python tests/test_findings.py
python tests/test_llm.py
```

## ⚠️ Avís legal

L'escaneig **actiu** (nmap i enumeració de serveis) només es pot executar contra **dominis o màquines teves o amb autorització explícita** (CTF, labs propis). L'objectiu ha d'estar llistat a `targets/authorized.txt`. Fer-ho contra sistemes de tercers sense permís és il·legal.
