#!/usr/bin/env python3
"""activity.py - extract DNS queries, TLS/QUIC SNI and HTTP Host headers."""

import hashlib
import hmac
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAX_VALUE = 120
SALT_V1 = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
SALT_V2 = bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9")


def migrate(db):
    db.execute("""CREATE TABLE IF NOT EXISTS activity(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts REAL, mac TEXT, ip TEXT, kind TEXT, value TEXT)""")
    db.execute("CREATE INDEX IF NOT EXISTS idx_act_ts ON activity(ts)")
    db.commit()


def log(db, lock, mac, ip, kind, value):
    if not value or len(value) > MAX_VALUE:
        return
    with lock:
        db.execute("INSERT INTO activity(ts, mac, ip, kind, value) VALUES(?,?,?,?,?)",
                   (time.time(), mac, ip, kind, value[:MAX_VALUE]))
        db.commit()


# ---------------------------------------------------------------- TLS

def _parse_hello(h):
    """h starts at a TLS/QUIC Handshake ClientHello (type 0x01)."""
    try:
        if len(h) < 40 or h[0] != 0x01:
            return None
        i = 4 + 2 + 32
        i += 1 + h[i]
        i += 2 + int.from_bytes(h[i:i + 2], "big")
        i += 1 + h[i]
        i += 2
        while i + 4 <= len(h):
            etype = int.from_bytes(h[i:i + 2], "big")
            elen = int.from_bytes(h[i + 2:i + 4], "big")
            i += 4
            if etype == 0 and elen > 5:
                nlen = int.from_bytes(h[i + 3:i + 5], "big")
                return h[i + 5:i + 5 + nlen].decode(errors="ignore").rstrip(".") or None
            i += elen
    except Exception:
        pass
    return None


def _sni(data):
    if len(data) < 6 or data[0] != 0x16 or data[5] != 0x01:
        return None
    return _parse_hello(data[5:])


def _host(data):
    for line in data.split(b"\r\n"):
        if line[:5].lower() == b"host:":
            return line[5:].strip().decode(errors="ignore").split(":")[0] or None
    return None


# ---------------------------------------------------------------- QUIC

def _hkdf(salt, ikm, label, length):
    secret = hmac.new(salt, ikm, hashlib.sha256).digest()
    full = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + b"\x00"
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(secret, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def _varint(buf, i):
    if i >= len(buf):
        raise ValueError
    head = buf[i]
    n = 1 << (head >> 6)
    return int.from_bytes(buf[i:i + n], "big") & ((1 << (n * 8 - 2)) - 1), i + n


def _quic_sni(data):
    """Decrypt a QUIC v1/v2 Initial and pull the SNI out of its ClientHello."""
    try:
        if len(data) < 48 or not (data[0] & 0x80) or (data[0] >> 4) & 0x03:
            return None
        ver = data[1:5]
        if ver == b"\x00\x00\x00\x01":
            salt = SALT_V1
        elif ver == b"\x6b\x33\x43\x37":
            salt = SALT_V2
        else:
            return None

        i = 5
        dlen = data[i]; i += 1
        dcid = data[i:i + dlen]; i += dlen
        i += 1 + data[i]                        # skip SCID
        tok, i = _varint(data, i)
        i += tok
        ln, i = _varint(data, i)
        pn_off = i

        key = _hkdf(salt, dcid, b"quic key", 16)
        iv = _hkdf(salt, dcid, b"quic iv", 12)
        hp = _hkdf(salt, dcid, b"quic hp", 16)

        sample = data[pn_off + 4:pn_off + 20]
        if len(sample) < 16:
            return None
        mask = Cipher(algorithms.AES(hp), modes.ECB()).encryptor().update(sample)

        first = data[0] ^ (mask[0] & 0x0f)
        pnlen = (first & 0x03) + 1
        pnb = bytes(data[pn_off + k] ^ mask[1 + k] for k in range(pnlen))
        pn = int.from_bytes(pnb, "big")
        header = bytes([first]) + data[1:pn_off] + pnb
        nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big")))

        pt = AESGCM(key).decrypt(nonce, data[pn_off + pnlen:pn_off + ln], header)

        j = 0
        while j < len(pt):
            ftype = pt[j]; j += 1
            if ftype == 0x00:
                continue
            if ftype == 0x06:
                _, j = _varint(pt, j)
                flen, j = _varint(pt, j)
                return _parse_hello(pt[j:j + flen])
            return None
    except Exception:
        return None


# ---------------------------------------------------------------- dispatch

def parse(pkt):
    """Return (kind, value) for a packet carrying a browsable destination."""
    from scapy.all import DNS, DNSQR, TCP, UDP, Raw

    if DNS in pkt and UDP in pkt and pkt[UDP].dport == 53 and pkt[DNS].qd is not None:
        q = pkt[DNS].qd
        if isinstance(q, DNSQR):
            name = (q.qname.decode(errors="ignore") if isinstance(q.qname, bytes)
                    else str(q.qname)).rstrip(".")
            if name and not name.endswith(".arpa") and "in-addr" not in name:
                return ("dns", name)

    if UDP in pkt and pkt[UDP].dport == 443 and Raw in pkt:
        name = _quic_sni(bytes(pkt[Raw].load))
        if name:
            return ("quic", name)

    if TCP in pkt and Raw in pkt:
        if pkt[TCP].dport == 443:
            name = _sni(bytes(pkt[Raw].load))
            if name:
                return ("sni", name)
        elif pkt[TCP].dport == 80:
            name = _host(bytes(pkt[Raw].load))
            if name:
                return ("http", name)
    return None
