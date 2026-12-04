# -*- coding: utf-8 -*-
"""
Prova funzionale eseguita da GitHub Actions su Windows prima della compilazione.
Esegue un'acquisizione reale di https://example.com senza interfaccia grafica e controlla
i nuovi elementi della versione 4.3: verifica dell'ambiente, origine delle pagine, verifica
dei certificati, audio (anche se il server di compilazione non ha una scheda audio),
marca temporale con ripiego su FreeTSA, credenziali cifrate e verbale.

SPDX-License-Identifier: EUPL-1.2
"""

import json
import queue
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import webacq_gui as W  # noqa: E402
import evidenze as E    # noqa: E402
import verbale as V     # noqa: E402

W.V = V
errori = []


def check(cond, msg):
    print(("OK   " if cond else "ERRORE ") + msg)
    if not cond:
        errori.append(msg)


def attendi(q, cond, timeout=180):
    fine = time.time() + timeout
    while time.time() < fine:
        try:
            kind, data = q.get(timeout=0.5)
        except queue.Empty:
            continue
        if kind == "log":
            print("   ", data)
        elif kind == "fatal":
            raise SystemExit(f"errore fatale del worker: {data}")
        if cond(kind, data):
            return data
    raise SystemExit("tempo scaduto in attesa del worker")


# --- credenziali cifrate con DPAPI
cif = E.proteggi_segreto("segreto di prova")
check(cif and "segreto" not in cif and E.leggi_segreto(cif) == "segreto di prova",
      "cifratura e decifratura DPAPI della password")

# --- verifica dell'ambiente
amb = E.verifica_ambiente()
check("file_hosts" in amb and "proxy" in amb, "verifica di file hosts e proxy")

# --- acquisizione completa con marca qualificata non raggiungibile (ripiego su FreeTSA)
out = Path(tempfile.mkdtemp(prefix="wfe_prova_"))
q = queue.Queue()
w = W.Worker(q)
w.start()
attendi(q, lambda k, d: k == "state" and d == "idle", 120)
w.send("start", {"case": "PROVA-CI", "operator": "Prova automatica", "url": "https://example.com/",
                 "mode": "public", "out": str(out), "tsa": True, "chrome": False, "audio": True,
                 "platform": None,
                 "tsa_conf": {"nome": "Certificatore di prova", "url": "https://tsa.invalid/tsr",
                              "utente": "utente", "password": "password", "qualificata": True}})
attendi(q, lambda k, d: k == "state" and d == "acquiring")
time.sleep(3)
w.send("capture")
attendi(q, lambda k, d: k == "captures")
attendi(q, lambda k, d: k == "state" and d == "acquiring")
w.send("finish")
case_dir = Path(attendi(q, lambda k, d: k == "done", 300))
w.send("quit")

acq = case_dir / "acquisizione"
m = json.loads((acq / "manifest.json").read_text(encoding="utf-8"))
check(m["strumento"].endswith("4.3.1"), "versione 4.3.1 nel manifest")
check("ambiente" in m, "ambiente registrato nel manifest")
check(m.get("audio", {}).get("stato") in ("registrato", "non disponibile"),
      f"stato dell'audio gestito ({m.get('audio')})")
orig = m.get("origine_pagine", [])
check(any(o.get("ip_server") for o in orig), f"IP del server della pagina ({orig})")
check(any(o.get("tls") for o in orig), "dati TLS della pagina dal browser")
srv = m.get("verifica_server", [])
check(any(s.get("sha256_certificato") for s in srv), f"verifica indipendente del certificato ({srv})")
check((acq / "rete" / "rete.json").exists(), "file rete/rete.json")
check(any((acq / "rete" / "certificati").glob("*.pem")), "certificato PEM salvato")
clog = (case_dir / "chiusura.log").read_text(encoding="utf-8")
check("non ottenuta" in clog and "Tipo: non qualificata | Servizio: FreeTSA" in clog,
      "ripiego su FreeTSA quando la marca qualificata non risponde")
check((case_dir / "acquisizione.zip.tsr").exists(), "marca temporale salvata")
check("Firmata da:" in clog, "firmatario della marca letto dal token")
names = [l.split("  ", 1)[1] for l in (acq / "hash_sha256.txt").read_text(encoding="utf-8").splitlines()]
check("rete/rete.json" in names, "rete.json compreso nelle impronte")

# --- copia di consultazione: audio sintetico unito al video reale prodotto da Playwright
import math, struct, wave  # noqa: E402
import mkvmux  # noqa: E402
webm = next((acq / "video").glob("*.webm"))
wav = out / "prova.wav"
with wave.open(str(wav), "wb") as wv:
    wv.setnchannels(2); wv.setsampwidth(2); wv.setframerate(48000)
    wv.writeframes(b"".join(struct.pack("<hh", int(8000 * math.sin(i / 20)), 0) for i in range(48000 * 3)))
mkv = out / "prova.mkv"
info = mkvmux.unisci(webm, wav, mkv, 0.05, "prova")
print("   ", info)
_, _, orig = mkvmux.leggi_webm(webm)
_, _, merged = mkvmux.leggi_webm(mkv)
def frames(path, blocks):
    with open(path, "rb") as fh:
        res = []
        for t, k, off, ln in blocks:
            fh.seek(off); res.append(fh.read(ln))
        return res
check(len(orig) > 0 and frames(webm, orig) == frames(mkv, merged),
      f"copia MKV: {len(orig)} fotogrammi identici a quelli del video originale")
check(info["campioni_audio"] == 48000 * 3, "copia MKV: tutti i campioni audio presenti")

# --- richiesta con autenticazione (FreeTSA ignora le credenziali: si prova l'invio)
prova = out / "prova.bin"
prova.write_bytes(b"prova")
righe = []
tsr = W.rfc3161_timestamp(prova, righe.append, {"nome": "FreeTSA con credenziali", "url": W.TSA_URL,
                                                "utente": "u", "password": "p", "qualificata": True})
print("\n".join("    " + r for r in righe))
check(tsr is not None and any("Tipo: qualificata" in r for r in righe),
      "richiesta di marca con autenticazione")

# --- verbale
vb = V.generate_verbale(case_dir, {"operatori": "Prova automatica | Tecnico | Ente"})
from docx import Document  # noqa: E402
testo = "\n".join(p.text for p in Document(vb).paragraphs)
check("non è stata ottenuta" in testo, "verbale: ripiego sulla marca non qualificata")
check("certificato di sicurezza" in testo, "verbale: verifica dei certificati")

print()
if errori:
    print(f"{len(errori)} controlli non superati")
    sys.exit(1)
print("Tutti i controlli superati")
