#!/usr/bin/env python3
import glob, sys
import xml.etree.ElementTree as ET

seen, errors = {}, []
for f in sorted(glob.glob("rules/*.xml")):
    try:
        root = ET.fromstring("<root>" + open(f, encoding="utf-8").read() + "</root>")
    except ET.ParseError as e:
        errors.append(f"{f}: XML error: {e}"); continue
    for r in root.iter("rule"):
        rid = int(r.get("id"))
        if not 100000 <= rid <= 120000:
            errors.append(f"{f}: rule {rid} outside custom range")
        if rid in seen:
            errors.append(f"{f}: rule {rid} duplicates {seen[rid]}")
        seen[rid] = f
        if r.find("description") is None:
            errors.append(f"{f}: rule {rid} has no description")
        if r.find("mitre/id") is None:
            errors.append(f"{f}: rule {rid} has no <mitre><id>")
print(f"{len(seen)} rules checked")
sys.exit("\n".join(errors) if errors else 0)