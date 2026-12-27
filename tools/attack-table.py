"""Writes internal/soc/attack/techniques.tsv from the official ATT&CK data.

Usage: python3 tools/attack-table.py enterprise-attack.json > internal/soc/attack/techniques.tsv
The data: https://github.com/mitre-attack/attack-stix-data
"""
import json,sys
d=json.load(open(sys.argv[1]))["objects"]; byid={o["id"]:o for o in d}
ext=lambda o:next((r["external_id"] for r in o.get("external_references",[]) if r["source_name"]=="mitre-attack"),None)
live=lambda o: not o.get("revoked") and not o.get("x_mitre_deprecated")
ap=[o for o in d if o["type"]=="attack-pattern"]; names={ext(o):o["name"] for o in ap if live(o)}
rev={o["source_ref"]:o["target_ref"] for o in d if o["type"]=="relationship" and o["relationship_type"]=="revoked-by"}
rows={}
for o in ap:
    i=ext(o)
    if live(o):
        n=o["name"]
        if "." in i: n=names[i.split(".")[0]]+": "+n
        rows[i]=f"{i}\t{n}\t{','.join(k['phase_name'] for k in o['kill_chain_phases'])}"
for o in ap:
    i=ext(o)
    if i in rows or o["id"] not in rev: continue
    t=o["id"]; seen=set()
    while t in rev and t not in seen: seen.add(t); t=rev[t]
    if live(byid[t]) and ext(byid[t])!=i: rows[i]=f"{i}\t>{ext(byid[t])}\t"
print("\n".join(rows[k].rstrip() for k in sorted(rows)))
