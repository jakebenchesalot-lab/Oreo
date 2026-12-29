import json
import os

ROOT = r"D:\getoreo\Dumper"
oreo = json.load(open(os.path.join(ROOT, "cache", "oreoquick", "oreo.json"), encoding="utf-8"))
layout = json.load(open(os.path.join(ROOT, "cache", "layout_rows.json"), encoding="utf-8"))

out = []
for r in oreo:
    if "rva" in r and r["rva"]:
        out.append(("R", r["qual"], str(r["rva"])))
for r in layout:
    out.append(("L", r["qual"], str(r["value"]), r["kind"], str(r["fn"]), str(r["insn"])))

path = os.path.join(ROOT, "cache", "recipe_spec.tsv")
with open(path, "w", encoding="utf-8", newline="\n") as f:
    for row in out:
        f.write("\t".join(row) + "\n")
print("wrote", path, "R", sum(1 for r in out if r[0] == "R"), "L", sum(1 for r in out if r[0] == "L"))
