# -*- coding: utf-8 -*-
"""
Web Forensic Extractor - unione del video della sessione (WebM) e dell'audio (WAV) in una
copia di consultazione Matroska (.mkv), senza ricodifica e senza programmi esterni.

I fotogrammi del video vengono copiati byte per byte dal file WebM originale e i campioni
audio dal file WAV originale: le due tracce del file unito sono identiche agli originali,
che restano comunque nel pacchetto con le loro impronte.

Copyright (C) 2026 Giovanni Ciccarese
Concesso in licenza a norma dell'EUPL, versione 1.2 o successive (vedi LICENZA.txt e AVVISI.txt).
SPDX-License-Identifier: EUPL-1.2
"""

import os
import secrets
import struct
import wave

# ID degli elementi Matroska usati
EBML, SEGMENT, SEEKHEAD, SEEK, SEEKID, SEEKPOS = 0x1A45DFA3, 0x18538067, 0x114D9B74, 0x4DBB, 0x53AB, 0x53AC
INFO, TIMESCALE, DURATION, MUXAPP, WRITEAPP, TITLE = 0x1549A966, 0x2AD7B1, 0x4489, 0x4D80, 0x5741, 0x7BA9
TRACKS, TRACKENTRY, TRACKNUM, TRACKUID, TRACKTYPE, CODECID, NAME = 0x1654AE6B, 0xAE, 0xD7, 0x73C5, 0x83, 0x86, 0x536E
AUDIO, SAMPFREQ, CHANNELS, BITDEPTH, FLAGLACING = 0xE1, 0xB5, 0x9F, 0x6264, 0x9C
CLUSTER, TIMECODE, SIMPLEBLOCK, BLOCKGROUP, BLOCK, REFBLOCK = 0x1F43B675, 0xE7, 0xA3, 0xA0, 0xA1, 0xFB
CUES, CUEPOINT, CUETIME, CUETRACKPOS, CUETRACK, CUECLUSTERPOS = 0x1C53BB6B, 0xBB, 0xB3, 0xB7, 0xF7, 0xF1
VOID = 0xEC
TOP_LEVEL = {SEEKHEAD, INFO, TRACKS, CLUSTER, CUES, 0x1043A770, 0x1254C367, 0x1941A469}
MASTER = {SEGMENT, INFO, TRACKS, TRACKENTRY, CLUSTER, BLOCKGROUP}


class MkvError(Exception):
    pass


# =========================================================================== lettura EBML

def _read_vint(f, keep_marker):
    b = f.read(1)
    if not b:
        return None, 0
    first = b[0]
    length = 1
    mask = 0x80
    while length <= 8 and not (first & mask):
        mask >>= 1
        length += 1
    if length > 8:
        raise MkvError("numero EBML non valido")
    value = first if keep_marker else first & (mask - 1)
    rest = f.read(length - 1)
    if len(rest) != length - 1:
        return None, 0
    unknown = not keep_marker and value == mask - 1 and all(x == 0xFF for x in rest)
    for x in rest:
        value = (value << 8) | x
    if unknown:
        value = -1
    return value, length


def _elements(f, end):
    """Elementi figli fino alla posizione end (None = fine file). Restituisce
    (id, dimensione, inizio dati); dimensione -1 = sconosciuta."""
    while end is None or f.tell() < end:
        eid, n = _read_vint(f, True)
        if eid is None:
            return
        size, m = _read_vint(f, False)
        if size is None:
            return
        yield eid, size, f.tell()


def _uint(data):
    return int.from_bytes(data, "big") if data else 0


def leggi_webm(path):
    """Restituisce (scala dei tempi in ns, voce della traccia video, elenco dei blocchi
    video come (tempo_ns, chiave, dati)). I dati sono i fotogrammi originali."""
    size_file = os.path.getsize(path)
    scale = 1_000_000
    track_entry = None
    vnum = None
    blocks = []
    with open(path, "rb") as f:
        found_segment = False
        for eid, size, start in _elements(f, size_file):
            if eid == SEGMENT:
                found_segment = True
                seg_end = size_file if size < 0 else min(size_file, start + size)
                break
            f.seek(start + size)
        if not found_segment:
            raise MkvError("segmento Matroska assente")

        pos = start
        f.seek(pos)
        while f.tell() < seg_end:
            eid, n = _read_vint(f, True)
            if eid is None:
                break
            size, m = _read_vint(f, False)
            dstart = f.tell()
            if eid == INFO:
                for cid, cs, cst in _elements(f, dstart + size):
                    if cid == TIMESCALE:
                        scale = _uint(f.read(cs))
                    f.seek(cst + cs)
            elif eid == TRACKS:
                for cid, cs, cst in _elements(f, dstart + size):
                    if cid == TRACKENTRY:
                        raw = f.read(cs)
                        info = _parse_children(raw)
                        if _uint(info.get(TRACKTYPE, b"")) == 1 and track_entry is None:
                            track_entry = raw
                            vnum = _uint(info.get(TRACKNUM, b""))
                    f.seek(cst + cs)
            elif eid == CLUSTER:
                cend = seg_end if size < 0 else dstart + size
                ctime = 0
                while f.tell() < cend:
                    here = f.tell()
                    cid, _ = _read_vint(f, True)
                    if cid is None:
                        break
                    cs, _ = _read_vint(f, False)
                    cst = f.tell()
                    if size < 0 and cid in TOP_LEVEL:
                        f.seek(here)  # cluster a dimensione sconosciuta: inizia il successivo
                        break
                    if cid == TIMECODE:
                        ctime = _uint(f.read(cs))
                    elif cid == SIMPLEBLOCK:
                        b = _parse_block(f, cst, cs, vnum, ctime, scale, None)
                        if b:
                            blocks.append(b)
                    elif cid == BLOCKGROUP:
                        bpos = None
                        ref = False
                        for gid, gs, gst in _elements(f, cst + cs):
                            if gid == BLOCK:
                                bpos = (gst, gs)
                            elif gid == REFBLOCK:
                                ref = True
                            f.seek(gst + gs)
                        if bpos:
                            b = _parse_block(f, bpos[0], bpos[1], vnum, ctime, scale, not ref)
                            if b:
                                blocks.append(b)
                    f.seek(cst + cs)
                continue
            if size < 0:
                raise MkvError("elemento di dimensione sconosciuta non gestito")
            f.seek(dstart + size)
    if track_entry is None:
        raise MkvError("traccia video assente")
    return scale, track_entry, blocks


def _parse_children(raw):
    import io
    out = {}
    f = io.BytesIO(raw)
    for eid, size, start in _elements(f, len(raw)):
        if size < 0:
            break
        out.setdefault(eid, raw[start:start + size])
        f.seek(start + size)
    return out


def _parse_block(f, start, size, vnum, ctime, scale, keyframe):
    """Legge solo l'intestazione del blocco: i dati restano nel file e vengono copiati
    al momento della scrittura (posizione e lunghezza)."""
    f.seek(start)
    tn, n = _read_vint(f, False)
    if tn != vnum:
        return None
    hdr = f.read(3)
    rel = struct.unpack(">h", hdr[:2])[0]
    flags = hdr[2]
    if flags & 0x06:
        raise MkvError("blocchi con lacing non gestiti")
    if keyframe is None:
        keyframe = bool(flags & 0x80)
    return ((ctime + rel) * scale, keyframe, start + n + 3, size - n - 3)


# =========================================================================== scrittura EBML

def _id(eid):
    return eid.to_bytes((eid.bit_length() + 7) // 8, "big")


def _size(n, width=None):
    if width is None:
        width = 1
        while n >= (1 << (7 * width)) - 1:
            width += 1
    return ((1 << (7 * width)) | n).to_bytes(width, "big")


def _el(eid, payload):
    return _id(eid) + _size(len(payload)) + payload


def _u(eid, v):
    return _el(eid, v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big"))


def _f(eid, v):
    return _el(eid, struct.pack(">d", v))


def _s(eid, v):
    return _el(eid, v.encode("utf-8"))


def _void(total):
    """Elemento Void che occupa esattamente total byte (minimo 9)."""
    return _id(VOID) + _size(total - 9, 8) + b"\x00" * (total - 9)


def _video_track(raw):
    """Voce della traccia video originale con numero di traccia 1, il resto invariato."""
    import io
    f = io.BytesIO(raw)
    out = b""
    for eid, size, start in _elements(f, len(raw)):
        data = raw[start:start + size]
        out += _u(TRACKNUM, 1) if eid == TRACKNUM else _el(eid, data)
        f.seek(start + size)
    return _el(TRACKENTRY, out)


def unisci(video_path, audio_path, out_path, ritardo_audio_s=0.0, titolo=""):
    """Crea out_path con la traccia video di video_path e la traccia audio di audio_path.
    ritardo_audio_s: secondi tra l'inizio del video e l'inizio dell'audio (positivo se
    l'audio è iniziato dopo). Restituisce un dizionario con i dati dell'operazione."""
    scale, track_raw, vblocks = leggi_webm(video_path)
    if not vblocks:
        raise MkvError("il video non contiene fotogrammi")
    with wave.open(str(audio_path), "rb") as w:
        if w.getsampwidth() != 2 or w.getcomptype() != "NONE":
            raise MkvError("formato audio non supportato")
        rate, channels, nframes = w.getframerate(), w.getnchannels(), w.getnframes()
        fb = 2 * channels
        skip = 0
        if ritardo_audio_s < 0:  # audio iniziato prima del video: si scarta la parte iniziale
            skip = min(nframes, int(round(-ritardo_audio_s * rate)))
            w.readframes(skip)
        offset_ns = max(0.0, ritardo_audio_s) * 1e9
        chunk = max(1, rate // 10)  # blocchi audio da 100 ms

        def audio_blocks():
            idx = 0
            while True:
                data = w.readframes(chunk)
                if not data:
                    return
                yield (int(offset_ns + idx * 1e9 / rate), True, data, 2)
                idx += len(data) // fb

        def video_blocks():
            with open(video_path, "rb") as vf:
                for t, k, off, ln in vblocks:
                    vf.seek(off)
                    yield (t, k, vf.read(ln), 1)

        return _scrivi(out_path, track_raw, rate, channels, video_blocks(), audio_blocks(),
                       titolo, len(vblocks), nframes - skip)


def _interleave(vgen, agen):
    a = next(agen, None)
    for v in vgen:
        while a is not None and a[0] <= v[0]:
            yield a
            a = next(agen, None)
        yield v
    while a is not None:
        yield a
        a = next(agen, None)


def _scrivi(out_path, track_raw, rate, channels, vgen, agen, titolo, nvideo, naudio):
    tracks = _el(TRACKS, _video_track(track_raw) + _el(TRACKENTRY, b"".join([
        _u(TRACKNUM, 2), _u(TRACKUID, secrets.randbits(63) | 1), _u(TRACKTYPE, 2),
        _u(FLAGLACING, 0), _s(CODECID, "A_PCM/INT/LIT"), _s(NAME, "Audio di sistema"),
        _el(AUDIO, _f(SAMPFREQ, float(rate)) + _u(CHANNELS, channels) + _u(BITDEPTH, 16))])))
    seek_reserve = 120
    with open(out_path, "wb") as out:
        out.write(_el(EBML, b"".join([_u(0x4286, 1), _u(0x42F7, 1), _u(0x42F2, 4),
                                      _u(0x42F3, 8), _s(0x4282, "matroska"),
                                      _u(0x4287, 4), _u(0x4285, 2)])))
        out.write(_id(SEGMENT))
        seg_size_pos = out.tell()
        out.write(_size(0, 8))
        seg_start = out.tell()
        out.write(_void(seek_reserve))
        info_pos = out.tell() - seg_start
        info_body = (_u(TIMESCALE, 1_000_000) + _s(MUXAPP, "Web Forensic Extractor")
                     + _s(WRITEAPP, "Web Forensic Extractor") + (_s(TITLE, titolo) if titolo else b""))
        dur_el = _id(DURATION) + _size(8) + struct.pack(">d", 0.0)
        out.write(_id(INFO) + _size(len(info_body) + len(dur_el)) + info_body)
        dur_pos = out.tell() + len(_id(DURATION)) + 1
        out.write(dur_el)
        tracks_pos = out.tell() - seg_start
        out.write(tracks)

        cues = []
        cluster = []
        ctime = None
        has_key = False
        end_ms = 0

        def flush():
            nonlocal cluster, ctime, has_key
            if not cluster:
                return
            pos = out.tell() - seg_start
            body = _u(TIMECODE, ctime) + b"".join(cluster)
            out.write(_el(CLUSTER, body))
            if has_key is not False:
                cues.append((has_key, pos))
            cluster, ctime, has_key = [], None, False

        # i blocchi video non sono sempre in ordine di tempo (riordino del codificatore):
        # l'unione segue l'ordine del file per il video e inserisce l'audio per tempo
        merged = _interleave(vgen, agen)
        for t_ns, key, data, track in merged:
            ms = int(round(t_ns / 1_000_000))
            if ctime is not None and (ms - ctime > 5000 or (track == 1 and key and ms - ctime >= 1000)):
                flush()
            if ctime is None:
                ctime = ms
            rel = ms - ctime
            if track == 1 and key and has_key is False:
                has_key = ms
            cluster.append(_el(SIMPLEBLOCK, _size(track) + struct.pack(">h", rel)
                               + bytes([0x80 if key else 0]) + data))
            dur = 100 if track == 2 else 40
            end_ms = max(end_ms, ms + dur)
        flush()

        cues_pos = out.tell() - seg_start
        out.write(_el(CUES, b"".join(
            _el(CUEPOINT, _u(CUETIME, t) + _el(CUETRACKPOS, _u(CUETRACK, 1) + _u(CUECLUSTERPOS, p)))
            for t, p in cues)))
        seg_end = out.tell()

        seekhead = _el(SEEKHEAD, b"".join(
            _el(SEEK, _el(SEEKID, _id(eid)) + _u(SEEKPOS, p))
            for eid, p in ((INFO, info_pos), (TRACKS, tracks_pos), (CUES, cues_pos))))
        if len(seekhead) > seek_reserve - 9:
            raise MkvError("spazio per l'indice insufficiente")
        out.seek(seg_start)
        out.write(seekhead + _void(seek_reserve - len(seekhead)))
        out.seek(seg_size_pos)
        out.write(_size(seg_end - seg_start, 8))
        out.seek(dur_pos)
        out.write(struct.pack(">d", float(end_ms)))
    return {"file": os.path.basename(out_path), "fotogrammi_video": nvideo,
            "campioni_audio": naudio, "durata_s": round(end_ms / 1000, 1),
            "frequenza_hz": rate, "canali": channels}
