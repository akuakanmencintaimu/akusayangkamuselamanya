#!/usr/bin/env python3
"""activity.py - extract DNS queries, TLS SNI and HTTP Host headers."""

import time

MAX_VALUE = 120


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


def _sni(data):
    """Pull server_name out of a TLS ClientHello. No reassembly needed in practice."""
    try:
        if len(data) < 44 or data[0] != 0x16 or data[5] != 0x01:
            return None
        i = 9 + 2 + 32
        i += 1 + data[i]
        i += 2 + int.from_bytes(data[i:i + 2], "big")
        i += 1 + data[i]
        i += 2
        while i + 4 <= len(data):
            etype = int.from_bytes(data[i:i + 2], "big")
            elen = int.from_bytes(data[i + 2:i + 4], "big")
            i += 4
            if etype == 0 and elen > 5:
                nlen = int.from_bytes(data[i + 3:i + 5], "big")
                name = data[i + 5:i + 5 + nlen].decode(errors="ignore")
                return name.rstrip(".") or None
            i += elen
    except Exception:
        pass
    return None


def _host(data):
    for line in data.split(b"\r\n"):
        if line[:5].lower() == b"host:":
            return line[5:].strip().decode(errors="ignore").split(":")[0] or None
    return None


def parse(pkt):
    """Return (kind, value) for a packet carrying a browsable destination."""
    from scapy.all import DNS, DNSQR, IP, TCP, UDP, Raw

    if DNS in pkt and UDP in pkt and pkt[UDP].dport == 53 and pkt[DNS].qd is not None:
        q = pkt[DNS].qd
        if isinstance(q, DNSQR):
            name = (q.qname.decode(errors="ignore") if isinstance(q.qname, bytes)
                    else str(q.qname)).rstrip(".")
            if name and not name.endswith(".arpa") and "in-addr" not in name:
                return ("dns", name)

    if TCP in pkt and Raw in pkt:
        dport = pkt[TCP].dport
        if dport == 443:
            name = _sni(bytes(pkt[Raw].load))
            if name:
                return ("sni", name)
        elif dport == 80:
            name = _host(bytes(pkt[Raw].load))
            if name:
                return ("http", name)
    return None
