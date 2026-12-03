# -*- coding: utf-8 -*-
"""
Web Forensic Extractor - raccolta di elementi aggiuntivi a supporto dell'acquisizione:
audio di sistema, verifiche sull'ambiente (file hosts, proxy), origine dei contenuti
(DNS, IP, certificati TLS) e custodia cifrata delle credenziali della marca qualificata.

Copyright (C) 2026 Giovanni Ciccarese
Concesso in licenza a norma dell'EUPL, versione 1.2 o successive (vedi LICENZA.txt e AVVISI.txt).
SPDX-License-Identifier: EUPL-1.2
"""

import base64
import datetime as dt
import hashlib
import os
import queue
import socket
import ssl
import sys
import threading
import time
import wave
from pathlib import Path


def _utc():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


# =========================================================================== credenziali
# La password della marca qualificata è cifrata con DPAPI di Windows: solo lo stesso utente,
# sullo stesso computer, può decifrarla. Nel file delle preferenze non compare mai in chiaro.

def _dpapi(data, protect):
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(data, len(data))
    src = BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    dst = BLOB()
    fn = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    if protect:
        ok = fn(ctypes.byref(src), "Web Forensic Extractor", None, None, None, 0x1, ctypes.byref(dst))
    else:
        ok = fn(ctypes.byref(src), None, None, None, None, 0x1, ctypes.byref(dst))
    if not ok:
        raise OSError("operazione DPAPI non riuscita")
    try:
        return ctypes.string_at(dst.pbData, dst.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(dst.pbData)


def proteggi_segreto(testo):
    """Restituisce la password cifrata (testo base64) da salvare nelle preferenze."""
    if not testo:
        return ""
    if sys.platform != "win32":
        raise OSError("la cifratura delle credenziali è disponibile solo su Windows")
    return base64.b64encode(_dpapi(testo.encode("utf-8"), True)).decode("ascii")


def leggi_segreto(cifrato):
    if not cifrato:
        return ""
    return _dpapi(base64.b64decode(cifrato), False).decode("utf-8")


# =========================================================================== audio

class AudioRecorder:
    """Registra l'audio riprodotto dal computer (WASAPI loopback, uscita predefinita) in un
    file WAV. Non usa il microfono. Se l'uscita resta in silenzio Windows non fornisce
    campioni: il registratore inserisce silenzio, così la durata del file segue l'orologio
    e l'audio resta allineato al video della sessione."""

    CHUNK_S = 0.1

    def __init__(self, path, log):
        self.path = Path(path)
        self.log = log
        self.q = queue.Queue()
        self.stop_ev = threading.Event()
        self.info = {}
        self._pa = self._stream = self._thread = self._wav = None

    def start(self):
        try:
            import pyaudiowpatch as pyaudio
        except Exception as e:
            self.info = {"stato": "non disponibile", "motivo": f"componente audio assente ({e})"}
            self.log(f"Audio di sistema non registrato: componente audio non disponibile ({e})")
            return False
        try:
            self._pa = pyaudio.PyAudio()
            dev = self._pa.get_default_wasapi_loopback()
            self.rate = int(dev["defaultSampleRate"])
            self.channels = max(1, min(2, int(dev["maxInputChannels"])))
            self.frame_bytes = 2 * self.channels
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._wav = wave.open(str(self.path), "wb")
            self._wav.setnchannels(self.channels)
            self._wav.setsampwidth(2)
            self._wav.setframerate(self.rate)
            self.written = 0
            self.padded = 0

            def callback(in_data, frame_count, time_info, status):
                self.q.put(in_data)
                return (None, pyaudio.paContinue)

            self._stream = self._pa.open(
                format=pyaudio.paInt16, channels=self.channels, rate=self.rate, input=True,
                input_device_index=dev["index"],
                frames_per_buffer=int(self.rate * self.CHUNK_S), stream_callback=callback)
            self.t0 = time.monotonic()
            self.info = {"stato": "registrato", "dispositivo": dev.get("name", ""),
                         "frequenza_hz": self.rate, "canali": self.channels,
                         "formato": "WAV PCM 16 bit", "inizio_utc": _utc(),
                         "file": self.path.name}
            self._thread = threading.Thread(target=self._writer, daemon=True)
            self._thread.start()
            self.log(f"Registrazione audio di sistema avviata: {dev.get('name', '')}, "
                     f"{self.rate} Hz, {self.channels} canali (solo audio riprodotto, "
                     "nessun microfono)")
            return True
        except Exception as e:
            self.info = {"stato": "non disponibile", "motivo": str(e)}
            self.log(f"Audio di sistema non registrato: {e}")
            self._cleanup()
            return False

    def _writer(self):
        while not self.stop_ev.is_set() or not self.q.empty():
            try:
                data = self.q.get(timeout=self.CHUNK_S)
                self._wav.writeframes(data)
                self.written += len(data) // self.frame_bytes
            except queue.Empty:
                pass
            self._pad()

    def _pad(self, final=False):
        # silenzio solo se l'audio è indietro di oltre mezzo secondo rispetto all'orologio
        expected = int((time.monotonic() - self.t0) * self.rate)
        gap = expected - self.written
        if gap > (0 if final else self.rate // 2) and (final or self.q.empty()):
            self._wav.writeframes(b"\x00" * (gap * self.frame_bytes))
            self.written += gap
            self.padded += gap

    def stop(self):
        if not self._stream:
            return self.info
        try:
            self._stream.stop_stream()
        except Exception:
            pass
        self.stop_ev.set()
        self._thread.join(timeout=10)
        try:
            self._pad(final=True)
        except Exception:
            pass
        self.info["fine_utc"] = _utc()
        self.info["durata_s"] = round(self.written / self.rate, 1)
        self.info["silenzio_inserito_s"] = round(self.padded / self.rate, 1)
        self._cleanup()
        self.log(f"Registrazione audio terminata: {self.info['durata_s']} s "
                 f"(di cui {self.info['silenzio_inserito_s']} s di silenzio inserito "
                 "per mantenere l'allineamento con il video)")
        return self.info

    def _cleanup(self):
        for fn in (lambda: self._stream.close(), lambda: self._wav.close(),
                   lambda: self._pa.terminate()):
            try:
                fn()
            except Exception:
                pass
        self._stream = None


# =========================================================================== ambiente

HOSTS_PATH = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"


def verifica_ambiente():
    """File hosts e impostazioni proxy: elementi che, se alterati, potrebbero far mostrare
    al browser contenuti diversi da quelli pubblicati."""
    amb = {}
    try:
        raw = HOSTS_PATH.read_bytes()
        attive = [l.strip() for l in raw.decode("utf-8", "replace").splitlines()
                  if l.strip() and not l.strip().startswith("#")]
        amb["file_hosts"] = {"percorso": str(HOSTS_PATH),
                             "sha256": hashlib.sha256(raw).hexdigest(),
                             "voci_attive": attive}
    except Exception as e:
        amb["file_hosts"] = {"percorso": str(HOSTS_PATH), "errore": str(e)}

    proxy = {}
    if sys.platform == "win32":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
                for name in ("ProxyEnable", "ProxyServer", "AutoConfigURL"):
                    try:
                        proxy[name] = winreg.QueryValueEx(k, name)[0]
                    except OSError:
                        pass
        except Exception as e:
            proxy["errore"] = str(e)
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"):
        if os.environ.get(var):
            proxy[var] = os.environ[var]
    amb["proxy"] = proxy
    amb["proxy_attivo"] = bool(proxy.get("ProxyEnable") or proxy.get("AutoConfigURL")
                               or any(k.upper().endswith("PROXY") for k in proxy))
    return amb


def descrivi_ambiente(amb):
    h = amb.get("file_hosts", {})
    if "errore" in h:
        hosts = f"file hosts non leggibile ({h['errore']})"
    elif h.get("voci_attive"):
        hosts = f"file hosts con {len(h['voci_attive'])} voci attive: " + "; ".join(h["voci_attive"][:10])
    else:
        hosts = "file hosts senza voci attive"
    proxy = "proxy di sistema attivo: " + ", ".join(
        f"{k}={v}" for k, v in amb.get("proxy", {}).items()) if amb.get("proxy_attivo") \
        else "nessun proxy di sistema"
    return hosts, proxy


# =========================================================================== origine dei contenuti

_SIGLE = {"commonName": "CN", "organizationName": "O", "countryName": "C"}


def _nome_x509(seq):
    parti = []
    for rdn in seq or ():
        for k, v in rdn:
            if k in _SIGLE:
                parti.append(f"{_SIGLE[k]}={v}")
    return ", ".join(parti)


def sonda_server(host, port, cert_dir):
    """Risoluzione DNS e certificato TLS del server, con verifica della catena e del nome
    tramite l'archivio dei certificati del sistema. Il certificato viene salvato in PEM."""
    res = {"host": host, "porta": port, "ora_utc": _utc()}
    try:
        res["dns"] = sorted({ai[4][0] for ai in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
    except Exception as e:
        res["dns_errore"] = str(e)
        return res

    def connect(ctx):
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                return tls.getpeercert(binary_form=True), tls.getpeercert(), \
                    tls.getpeername()[0], tls.version()

    try:
        der, info, ip, proto = connect(ssl.create_default_context())
        res["verifica"] = "valido (catena e nome verificati con l'archivio di sistema)"
    except ssl.SSLCertVerificationError as e:
        res["verifica"] = f"NON valido: {e.verify_message or e}"
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            der, info, ip, proto = connect(ctx)
        except Exception as e2:
            res["errore"] = str(e2)
            return res
    except Exception as e:
        res["errore"] = str(e)
        return res

    res["ip_connesso"] = ip
    res["protocollo"] = proto
    res["sha256_certificato"] = hashlib.sha256(der).hexdigest()
    try:
        from asn1crypto import x509
        tbs = x509.Certificate.load(der)["tbs_certificate"]
        res["soggetto"] = tbs["subject"].human_friendly
        res["emittente"] = tbs["issuer"].human_friendly
        res["valido_dal"] = tbs["validity"]["not_before"].native.isoformat()
        res["valido_al"] = tbs["validity"]["not_after"].native.isoformat()
    except Exception:
        if info:
            res["soggetto"] = _nome_x509(info.get("subject"))
            res["emittente"] = _nome_x509(info.get("issuer"))
            res["valido_dal"] = info.get("notBefore")
            res["valido_al"] = info.get("notAfter")
    try:
        cert_dir.mkdir(parents=True, exist_ok=True)
        nome = "".join(c if c.isalnum() or c in ".-" else "_" for c in host) + ".pem"
        (cert_dir / nome).write_text(ssl.DER_cert_to_PEM_cert(der), encoding="ascii")
        res["file_certificato"] = f"certificati/{nome}"
    except Exception as e:
        res["file_certificato_errore"] = str(e)
    return res


# =========================================================================== marca temporale

def firmatario_tsa(token_content):
    """Soggetto ed emittente del certificato con cui la TSA ha firmato la marca."""
    try:
        sd = token_content
        sid = sd["signer_infos"][0]["sid"]
        for c in sd["certificates"] or []:
            cert = c.chosen
            tbs = cert["tbs_certificate"]
            if sid.name == "issuer_and_serial_number" and \
                    tbs["serial_number"].native == sid.chosen["serial_number"].native:
                return tbs["subject"].human_friendly, tbs["issuer"].human_friendly
        if sd["certificates"]:
            tbs = sd["certificates"][0].chosen["tbs_certificate"]
            return tbs["subject"].human_friendly, tbs["issuer"].human_friendly
    except Exception:
        pass
    return None, None
