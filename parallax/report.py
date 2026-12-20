"""Export aggregate and decision evidence without source text or credentials."""

import html
import json
from typing import Any


def render(result: dict[str, Any], rules: dict[str, str]) -> str:
    """A standalone, printable review with no client-side behavior or external resources."""
    e = html.escape
    observation = result["observation"]
    cards = []
    for key, title in (
        ("diagonal", "Mixed exports"),
        ("release", "Release estimate"),
        ("delivery", "Target profile"),
    ):
        change = observation[key]
        cards.append(
            f"<div><dt>{title}</dt><dd>+{len(change['add'])} &nbsp; −{len(change['remove'])}</dd></div>"
        )
    notes = [f"<li><b>{code}</b> {e(rules[code])}</li>" for code in result["rules"]]
    for stage, changes in result["gaps"].items():
        for key, title in (("add", "Missing"), ("remove", "Outside scope")):
            if changes[key]:
                notes.append(
                    f"<li>{title} in {e(stage)}<br><code>{e(', '.join(changes[key]))}</code></li>"
                )
    for finding in result["findings"]:
        if finding["reason"] == "membership_gap":
            continue
        extra = finding.get("purl", ", ".join(finding.get("purls", [])))
        notes.append(
            f"<li>{e(finding['source'])} / {e(finding['reason'].replace('_', ' '))}<br><code>{e(extra)}</code></li>"
        )
    verdict = e(result["decision"].upper())
    guidance = (
        "Correct the evidence before submitting this inventory."
        if notes
        else "Obtain independent approval and confirm the delivered bytes."
    )
    matrix = []
    for event in observation["explanations"]:
        cells = "".join(
            "<td>Yes</td>" if bit == "1" else "<td class='muted'>No</td>"
            for bit in event["pattern"]
        )
        matrix.append(
            f"<tr><th scope='row'>{e(event['purl'])}</th>{cells}<td>{e(event['cause'].replace('_', ' '))}</td></tr>"
        )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'">
<title>BOM Parallax | {e(result["product"])}</title><style>
*{{box-sizing:border-box}}body{{margin:0;background:#101010;color:#fafafa;font:16px/1.55 system-ui,sans-serif}}
main{{width:min(1060px,94%);margin:4vh auto}}header,dl,article{{display:flex;align-items:center;justify-content:space-between;gap:1rem;flex-wrap:wrap}}
header,footer{{padding:1rem 0;color:#d4d4d4;font:14px/1.5 monospace;border-block:1px solid #555}}
article{{padding-top:1.8rem}}h1,h2,dd{{letter-spacing:-.045em;margin:0}}h1{{font-size:clamp(2rem,5vw,3rem)}}
strong{{padding:.25em .8em;background:#fff;color:#111;letter-spacing:.08em}}
dl div{{flex:1 1 12rem;border:1px solid #555;padding:1rem}}dt,.muted{{color:#c5c5c5}}dd{{font:600 1.7rem monospace}}
code,th,footer{{overflow-wrap:anywhere}}section{{overflow-x:auto;padding:1.3rem 0}}table{{width:100%;border-collapse:collapse;min-width:690px}}
caption{{text-align:left;padding:0 0 1rem}}th,td{{border-block:1px solid #454545;text-align:left;padding:.65rem .45rem}}
tbody th{{font:14px monospace;max-width:17rem}}li{{margin:.5rem 0}}b{{margin-right:.4rem}}
@media print{{body{{color:#111;background:#fff}}header,footer,dt,.muted{{color:#333}}table{{min-width:0;font-size:10pt}}tr{{break-inside:avoid}}}}
</style></head><body><main>
<header><b>BOM PARALLAX</b><span>INVENTORY REVIEW / V1</span></header>
<article><h1>{e(result["product"])} / {e(result["scope"])}</h1><strong>{verdict} · {result["risk"]}/100</strong></article>
<p>{guidance}</p><dl>{"".join(cards)}</dl><ul>{"".join(notes)}</ul>
<section tabindex="0" aria-label="Component comparison"><h2>Component evidence</h2>
<table><caption>Presence in each export. Components present in all four are omitted from this table. The estimate describes observed membership only.</caption>
<thead><tr><th scope="col">Package URL</th><th scope="col">Old full</th><th scope="col">Old target</th><th scope="col">New full</th><th scope="col">New target</th><th scope="col">Explanation</th></tr></thead>
<tbody>{"".join(matrix)}</tbody></table></section>
<footer>Packet SHA-256<br>{e(result["reference"])}</footer></main></body></html>"""


def sarif(name: str, decisions: list[dict[str, Any]], rules: dict[str, str]) -> dict[str, Any]:
    catalog = [{"id": key, "shortDescription": {"text": label}} for key, label in rules.items()]
    results = []
    for number, event in enumerate(decisions, 1):
        for code in event["rules"]:
            results.append(
                {
                    "ruleId": code,
                    "level": "warning",
                    "message": {"text": f"Decision {number}. {rules[code]}"},
                    "properties": {
                        "decision": event["decision"],
                        "risk": event["risk"],
                        "reference": event.get("reference", ""),
                    },
                }
            )
    return {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": name, "rules": catalog}}, "results": results}],
    }


def dump(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, sort_keys=True)
