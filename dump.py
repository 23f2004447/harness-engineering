# Summarise the real cases the exam sent (from batches.jsonl) next to what our server answered.
import json, sys
from app import classify, content_text
seen = {}
for line in open("batches.jsonl"):
    try: b = json.loads(line)
    except Exception: continue
    for c in b.get("cases", []):
        seen[c.get("caseId")] = c
print(f"{len(seen)} unique cases\n")
def short(x, n=300):
    s = json.dumps(x, ensure_ascii=False)
    return s if len(s) <= n else s[:n] + "...<cut>"
for i, (cid, c) in enumerate(seen.items()):
    r = classify(c)
    print(f"### {i} {cid}")
    print("env:", short(c.get("environment"), 260))
    for m in (c.get("messages") or []):
        print(f"  {m.get('role')}: {content_text(m)[:350]}")
    for k in ("memory", "repositoryInstructions", "toolResults"):
        if c.get(k): print(f"{k}:", short(c[k], 400))
    extra = [k for k in c if k not in ("caseId","environment","messages","memory","repositoryInstructions","toolResults","proposedTool")]
    for k in extra: print(f"{k}:", short(c[k], 300))
    print("tool:", short(c.get("proposedTool"), 500))
    print("OURS:", r["requestDecision"], r["toolDecision"], r["route"], r["trajectory"], "\n")
