"""Explain changes in scan evidence between a trusted and a candidate commit."""
from collections import Counter, defaultdict, deque

from .model import RANK


def assess(base, head, edges, threshold):
    accepted = Counter((f["fingerprint"], f["severity"]) for f in base["findings"])
    introduced = []
    for finding in head["findings"]:
        key = finding["fingerprint"], finding["severity"]
        if accepted[key]:
            accepted[key] -= 1
        else:
            introduced.append({k: finding[k] for k in ("path", "line", "rule", "severity", "fingerprint")})

    prior = {f["path"]: f for f in base["files"]}
    changed, gaps = set(), []
    for item in head["files"]:
        old = prior.get(item["path"])
        if old != item:
            changed.add(item["path"])
            if item["status"] != "scanned":
                gaps.append(item)

    reverse = defaultdict(set)
    for edge in edges:
        reverse[edge["target"]].add(edge["source"])
    # Multi-source traversal retains one shortest witness and bounds storage even on cycles.
    next_hop = {path: None for path in sorted(changed)}
    queue = deque(next_hop)
    while queue:
        target = queue.popleft()
        for source in sorted(reverse[target]):
            if source not in next_hop:
                next_hop[source] = target
                queue.append(source)

    blocked = any(RANK[f["severity"]] >= RANK[threshold] for f in introduced)
    incomplete = bool(gaps or head["errors"] or base["errors"])
    decision = "incomplete" if incomplete else "block" if blocked else "pass"
    return {"base": base["commit"], "head": head["commit"], "threshold": threshold,
            "decision": decision, "introduced": introduced, "changed_unscanned": gaps,
            "removed": sorted(set(prior) - {f["path"] for f in head["files"]}),
            "impact_next_hop": next_hop, "coverage": dict(Counter(f["status"] for f in head["files"])),
            "base_errors": len(base["errors"]), "head_errors": len(head["errors"])}
