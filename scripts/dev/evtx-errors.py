#!/usr/bin/env python3
"""Errors and warnings (level <= 3) of Windows event logs, as one line each (#13 VM diagnosis).
usage: evtx-errors.py <file.evtx>... [--all]"""
import sys, re
import Evtx.Evtx as evtx
show_all = "--all" in sys.argv
for fn in [a for a in sys.argv[1:] if a != "--all"]:
    try:
        with evtx.Evtx(fn) as log:
            for rec in log.records():
                try:
                    x = rec.xml()
                except Exception:
                    continue
                lvl = re.search(r"<Level>(\d+)</Level>", x)
                lvl = int(lvl.group(1)) if lvl else 4
                if not show_all and lvl > 3:
                    continue
                t = re.search(r'SystemTime="([^"]+)"', x)
                prov = re.search(r'Provider Name="([^"]+)"', x)
                eid = re.search(r"<EventID[^>]*>(\d+)</EventID>", x)
                data = " | ".join(d for d in re.findall(r"<Data[^>]*>([^<]*)</Data>", x) if d.strip())[:400]
                print(f"{t.group(1)[:19] if t else '?'} L{lvl} {fn.rsplit('/',1)[-1][:40]} {prov.group(1) if prov else '?'} {eid.group(1) if eid else '?'}: {data}")
    except Exception as e:
        print(f"{fn}: {e}")
