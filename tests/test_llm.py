"""Reintents de la capa LLM. Sense xarxa ni esperes.

    .venv\\Scripts\\python.exe tests\\test_llm.py
"""
import io
import json
import os
import sys
import urllib.error
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from argus import llm

BONA = {"candidates": [{"content": {"parts": [{"text": "hola"}]}}]}


def prova(*respostes, cos=b""):
    """Cada resposta és un codi HTTP d'error o un dict. Retorna (resultat, crides)."""
    pendents, crides = list(respostes), []

    def urlopen(req, timeout):
        crides.append(1)
        r = pendents.pop(0)
        if isinstance(r, int):
            raise urllib.error.HTTPError("u", r, "x", {}, io.BytesIO(cos))
        return io.BytesIO(json.dumps(r).encode())

    llm.urllib.request.urlopen = urlopen
    try:
        return llm.ask("x", "gemini"), len(crides)
    except llm.LLMError:
        return None, len(crides)


def main():
    os.environ["GEMINI_API_KEY"] = "prova"
    esperes = []
    llm.time.sleep = esperes.append
    assert prova(429, 503, BONA) == ("hola", 3), "els errors transitoris es reintenten"
    assert prova(503, 503, 503) == (None, 3), "al tercer intent es rendeix"
    assert prova(400) == (None, 1), "una clau dolenta no es reintenta"
    assert prova({"candidates": []}) == (None, 1), "resposta bloquejada -> LLMError"
    trossos = {"candidates": [{"content": {"parts": [{"text": '{"a":'}, {"text": "1}"}]}}]}
    assert prova(trossos) == ('{"a":1}', 1), "s'han d'unir tots els trossos"
    def quota(quota_id):
        return json.dumps({"error": {"details": [{"violations": [{"quotaId": quota_id}]},
                                                 {"retryDelay": "13s"}]}}).encode()
    esperes.clear()
    assert prova(429, BONA, cos=quota("RequestsPerMinute")) == ("hola", 2)
    assert esperes == [14], "s'ha d'esperar el que demana Gemini"
    assert prova(429, BONA, cos=quota("RequestsPerDay")) == (None, 1), "la quota diària no es reintenta"
    print("OK: LLM")


if __name__ == "__main__":
    main()
