# ARGUS

Agent d'enumeració amb IA. Donat un objectiu (domini o IP autoritzada), **raona** quins passos de recon fer, executa les eines, llegeix els resultats i entrega un **informe prioritzat**. No és un script que crida eines: és una IA que fa recon.

Forma part d'un projecte més gran (un agent que fa pentests de forma autònoma); ARGUS n'és el **mòdul d'enumeració**.

> Estat: **en desenvolupament** (Capa 1: el recon actiu només s'ha provat amb màquines simulades). Vegeu [SPEC.md](SPEC.md) per a l'arquitectura i el pla.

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
python cli.py exemple.com             # recon passiu d'un domini
python cli.py 10.10.10.10 --active    # recon actiu d'una IP autoritzada
```

### Recon actiu

nmap i curl s'executen en una Kali per SSH, no al teu equip. Cal:

1. Accés SSH a la Kali amb clau (sense contrasenya). No fa falta `sudo`.
2. Afegir a `.env` `ARGUS_SSH_HOST=usuari@127.0.0.1` i `ARGUS_SSH_PORT=2222`.
3. Copiar `targets/authorized.example.txt` a `targets/authorized.txt` i posar-hi la IP, una per línia.

Si la IP no és a la llista, ARGUS no envia cap ordre. L'LLM només pot triar una eina i ports que ja s'han vist oberts; el codi valida la tria i construeix l'ordre. No es segueixen redireccions web.

## Què fa

1. L'LLM tria la següent eina segons el que ja s'ha trobat. Passives: `dns`, `http_fingerprint` i `email_auth`. Actives: `port_scan`, `service_scan` i `http_port`. Si la tria no és vàlida, decideix una regla fixa, i l'informe indica qui ha decidit cada pas.
2. Regles fixes ([argus/findings.py](argus/findings.py)) converteixen les dades en troballes `high`, `medium`, `low` o `info`. La severitat no la decideix l'LLM.
3. L'LLM redacta el resum i els propers passos.

L'informe es desa a `out/` en JSON i Markdown. El que no s'ha pogut comprovar (per exemple, per un timeout) surt en un apartat propi i no compta com a troballa. Si l'LLM no respon, el recon acaba igualment i l'informe ho indica.

El recon "passiu" consulta el DNS públic i fa una visita web normal a l'objectiu; no escaneja ports. Les dades recollides s'envien a l'API de Gemini.

## Tests

```bash
python tests/test_brain.py
python tests/test_findings.py
python tests/test_llm.py
python tests/test_active.py             # màquines simulades
python tests/test_active.py --gemini    # el mateix laboratori, amb decisions de Gemini
```

## ⚠️ Avís legal

L'escaneig **actiu** (nmap i enumeració de serveis) només es pot executar contra **dominis o màquines teves o amb autorització explícita** (CTF, labs propis). L'objectiu ha d'estar llistat a `targets/authorized.txt`. Fer-ho contra sistemes de tercers sense permís és il·legal.
