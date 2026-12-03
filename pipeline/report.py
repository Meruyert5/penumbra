"""Render the detection run as a self-contained interactive HTML dashboard.

Run with:  python -m pipeline.report
Writes docs/index.html, which works offline, from file://, and on GitHub Pages.

The dashboard source lives in dashboard/ as four files (template.html,
styles.css, app.js, icon.svg). This module inlines them and injects one JSON
payload, so the published page has no external requests and no build step.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import shutil
import sys
import webbrowser
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from pipeline.common import (
    ALERTS_DIR,
    COMPILED_DIR,
    DOCS_DIR,
    ROOT,
    TACTIC_ORDER,
    ensure_dir,
)
from pipeline.correlate import load_specs
from pipeline.coverage import PRIORITY_TECHNIQUES, TACTIC_LABEL, coverage_tiles
from pipeline.labgen import SCENARIOS

LEVELS = ["critical", "high", "medium", "low"]
DASHBOARD_DIR = ROOT / "dashboard"
CASES_DIR = ROOT / "cases"
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")

# Local font files keep the report self-contained. All families are SIL OFL 1.1.
FONT_FILES = {
    "Fraunces": [
        {"file": "fraunces-latin.woff2", "weight": "100 900"},
        {"file": "fraunces-italic-latin.woff2", "weight": "100 900", "style": "italic"},
    ],
    "Manrope": [
        {"file": "manrope-latin.woff2", "weight": "200 800"},
    ],
    "JetBrains Mono": [
        {"file": "jetbrains-mono-latin.woff2", "weight": "100 800"},
    ],
}


def load_font_css(
    dashboard_dir: Path = DASHBOARD_DIR,
    font_files: dict[str, list[Any]] | None = None,
) -> str:
    entries_by_family = font_files or FONT_FILES
    rules: list[str] = []
    for family, entries in entries_by_family.items():
        for entry in entries:
            if isinstance(entry, dict):
                filename = str(entry["file"])
                weight = str(entry.get("weight", "400"))
                style = str(entry.get("style", "normal"))
                stretch = str(entry.get("stretch", "100%"))
            else:
                filename, weight = entry
                style = "normal"
                stretch = "100%"
            path = dashboard_dir / "fonts" / filename
            if not path.exists():
                raise SystemExit(f"Dashboard font missing: {path}")
            encoded = base64.b64encode(path.read_bytes()).decode("ascii")
            rules.append(
                '@font-face{font-family:"' + family + '";'
                f"font-style:{style};font-weight:{weight};font-stretch:{stretch};"
                "font-display:swap;"
                f'src:url(data:font/woff2;base64,{encoded}) format("woff2");'
                "}"
            )
    return "\n".join(rules)


def load_dashboard_source(
    dashboard_dir: Path = DASHBOARD_DIR,
    font_files: dict[str, list[Any]] | None = None,
) -> dict[str, str]:
    required = {
        "template": dashboard_dir / "template.html",
        "styles": dashboard_dir / "styles.css",
        "script": dashboard_dir / "app.js",
        "icon": dashboard_dir / "icon.svg",
    }
    missing = [str(path) for path in required.values() if not path.exists()]
    if missing:
        raise SystemExit("Dashboard source missing: " + ", ".join(missing))
    source = {key: path.read_text(encoding="utf-8") for key, path in required.items()}
    source["fonts"] = load_font_css(dashboard_dir, font_files)
    return source


def load_cases(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, list):
        raise SystemExit(f"{path} must contain a JSON list of case records")
    cases: list[dict[str, Any]] = []
    for item in document:
        slug = str(item.get("slug", ""))
        if not SLUG_RE.match(slug):
            raise SystemExit(f"Unsafe or missing case slug: {slug!r}")
        cases.append(
            {
                "id": item.get("id", ""),
                "slug": slug,
                "title": item.get("title", ""),
                "severity": str(item.get("severity", "medium")).lower(),
                "status": item.get("status", ""),
                "verdict": item.get("verdict", ""),
                "opened": item.get("opened", ""),
                "hosts": item.get("hosts") or [],
                "techniques": item.get("techniques") or [],
                "detections": item.get("detections") or [],
                "summary": item.get("summary", ""),
                "path": f"cases/{slug}/report.md",
            }
        )
    return cases


def copy_case_reports(cases: list[dict[str, Any]], docs_dir: Path) -> int:
    """Publish each case report beside the dashboard so links resolve on Pages."""
    copied = 0
    for case in cases:
        source = CASES_DIR / case["slug"] / "report.md"
        if not source.exists():
            print(f"  warning: {source} not found, case card will link to a missing file")
            continue
        target = docs_dir / "cases" / case["slug"] / "report.md"
        ensure_dir(target.parent)
        shutil.copy2(source, target)
        copied += 1
    ir_report = CASES_DIR / "IR.md"
    if ir_report.exists():
        target = docs_dir / "cases" / "IR.md"
        ensure_dir(target.parent)
        shutil.copy2(ir_report, target)
        copied += 1
    return copied


REPORT_LIBRARY = [
    (
        "Validation",
        "Evaluation and validation",
        "What the detection evidence proves, and what it does not.",
        "docs/evaluation.md",
    ),
    (
        "Validation",
        "Per-rule benchmark",
        "TP, FP, FN, precision, and recall across 16 labelled windows.",
        "docs/validation/benchmark.md",
    ),
    (
        "Validation",
        "Total scale run",
        "494,254 events, 50 detections, 11 correlations, and the baseline split.",
        "docs/validation/scale-results.md",
    ),
    (
        "Hunt",
        "Threat-hunting report",
        "Four hypotheses, their queries, evidence, verdicts, and detection changes.",
        "hunts/README.md",
    ),
    (
        "Cloud",
        "Cloud detection pack",
        "Three CloudTrail detections and the Apsis hand-off.",
        "cloud/README.md",
    ),
    (
        "Response",
        "Triage and response",
        "The dry-run engine, incident grouping, playbooks, and recommended actions.",
        "response/README.md",
    ),
    (
        "IR",
        "Incident-response casebook",
        "Three close-outs with containment, recovery, metrics, and lessons.",
        "cases/IR.md",
    ),
    (
        "Handoff",
        "Apsis handoff",
        "The observed-path alert, evidence, cut, and guardrails.",
        "integrations/apsis/README.md",
    ),
    (
        "Handoff",
        "Limen handoff",
        "The network signal, 26 cited events, and the v1.1 contract.",
        "integrations/limen/README.md",
    ),
    (
        "Handoff",
        "Limen case",
        "The delivered Limen case file and its evidence chain.",
        "integrations/limen/case.md",
    ),
    (
        "Handoff",
        "Limen response",
        "The delivered Limen response, containment, and recovery note.",
        "integrations/limen/response.md",
    ),
    (
        "Portfolio",
        "Evidence ledger",
        "The shared scale, delivery, and handoff ledger for the portfolio.",
        "docs/roadmap.md",
    ),
]


def load_reports(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Bundle each report's Markdown so the dashboard can read it in place.

    The cards used to send readers to raw `.md` files on GitHub. The dashboard
    is self-contained, so the text travels with it and a small in-page renderer
    turns it into a styled report. The repository link stays as the provenance
    action.
    """
    reports: list[dict[str, Any]] = []
    for case in cases:
        source = CASES_DIR / case["slug"] / "report.md"
        if not source.is_file():
            print(f"  warning: {source} not found, report card will be skipped")
            continue
        reports.append(
            {
                "id": "case-" + str(case["slug"]),
                "type": "Case",
                "title": str(case["id"]) + " / " + str(case["title"]),
                "question": case.get("summary", ""),
                "path": case["path"],
                "body": source.read_text(encoding="utf-8"),
            }
        )
    for index, (report_type, title, question, relative) in enumerate(REPORT_LIBRARY):
        source = ROOT / relative
        if not source.is_file():
            print(f"  warning: {source} not found, report card will be skipped")
            continue
        reports.append(
            {
                "id": f"report-{index:02d}",
                "type": report_type,
                "title": title,
                "question": question,
                "path": relative,
                "body": source.read_text(encoding="utf-8"),
            }
        )
    return reports


def coverage_payload(compiled: list[dict[str, Any]], correlations: list[Any]) -> dict[str, Any]:
    tiles, covered = coverage_tiles(compiled, correlations)
    tactics: list[dict[str, Any]] = []
    for tactic in TACTIC_ORDER:
        if tactic not in tiles:
            continue
        rows = []
        for technique, meta in sorted(tiles[tactic].items()):
            rows.append(
                {
                    "technique": technique,
                    "name": meta["name"],
                    "level": meta["level"],
                    "title": meta["title"],
                }
            )
        tactics.append({"tactic": tactic, "label": TACTIC_LABEL.get(tactic, tactic), "tiles": rows})

    priority = list(PRIORITY_TECHNIQUES)
    covered_priority = [technique for technique in priority if technique in covered]
    gaps = [
        {"technique": technique, "name": PRIORITY_TECHNIQUES[technique][0]}
        for technique in priority
        if technique not in covered
    ]
    return {
        "tactics": tactics,
        "priority": len(priority),
        "covered": len(covered_priority),
        "gaps": gaps,
        "covered_techniques": sorted(covered),
    }


def pipeline_payload(
    meta: dict[str, Any],
    alerts: list[dict[str, Any]],
    correlations: list[dict[str, Any]],
    cases: list[dict[str, Any]],
    events: int,
) -> list[dict[str, Any]]:
    return [
        {
            "label": "Generate",
            "title": "Seeded telemetry",
            "detail": f"{len(SCENARIOS) - 1} attack scenarios plus a benign baseline across Windows, Linux, web, cloud, and network sources.",
            "count": f"{events:,}",
            "artifact": "lab/logs/*.ndjson",
        },
        {
            "label": "Compile",
            "title": "Sigma to EQL",
            "detail": "Every rule is translated to Elasticsearch EQL and Kibana KQL with ECS field names.",
            "count": str(meta.get("sigma_rules", 0)),
            "artifact": "rules/compiled/rules.json",
        },
        {
            "label": "Detect",
            "title": "Execute the library",
            "detail": "Queries run against live indices in one window. Errors surface instead of silently dropping.",
            "count": str(meta.get("rules_evaluated", 0)),
            "artifact": "alerts/alerts.json",
        },
        {
            "label": "Correlate",
            "title": "Add the volume logic",
            "detail": "Threshold and distinct-value specs catch spraying, scanning, and file bursts that single events miss.",
            "count": str(len(correlations)),
            "artifact": "alerts/correlations.json",
        },
        {
            "label": "Triage",
            "title": "Write the case",
            "detail": "Alerts become investigations with timeline, evidence, verdict, containment, and detection fixes.",
            "count": str(len(cases)),
            "artifact": "cases/*/report.md",
        },
    ]


def build_payload(
    alerts_path: Path,
    rules_path: Path,
    cases_path: Path,
) -> dict[str, Any]:
    if not alerts_path.exists():
        raise SystemExit(f"{alerts_path} not found. Run: python -m pipeline.detect")
    if not rules_path.exists():
        raise SystemExit(f"{rules_path} not found. Run: python -m pipeline.compile")

    document = json.loads(alerts_path.read_text(encoding="utf-8"))
    compiled = json.loads(rules_path.read_text(encoding="utf-8"))
    specs = load_specs()
    cases = load_cases(cases_path)
    reports = load_reports(cases)

    alerts = document.get("alerts") or []
    correlations = document.get("correlations") or []
    errors = document.get("errors") or []
    meta = dict(document.get("meta") or {})

    # Case reports name rules by file stem, not UUID. Annotate each match so the
    # dashboard can join a case to the exact detection row that fired.
    rule_names = {
        str(rule.get("id")): Path(str(rule.get("source_file", ""))).stem
        for rule in compiled
    }
    for alert in alerts:
        alert["rule"] = rule_names.get(str(alert.get("rule_id")), "")

    severity = Counter(str(alert.get("level", "low")).lower() for alert in alerts)
    severity_counts = {level: severity.get(level, 0) for level in LEVELS}

    coverage = coverage_payload(compiled, specs)
    techniques = {technique for rule in compiled for technique in rule.get("techniques") or []}
    tactics = {tactic for rule in compiled for tactic in rule.get("tactics") or []}
    events = int(meta.get("events_indexed") or 0)

    meta.update(
        {
            "sigma_rules": len(compiled),
            "correlation_specs": len(specs),
            "scenarios": len(SCENARIOS),
            "priority_techniques": coverage["priority"],
            "covered_priority": coverage["covered"],
            "gaps": len(coverage["gaps"]),
            "techniques": len(techniques),
            "tactics": len(tactics),
            "errors": errors,
            "generated": meta.get("generated") or datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "events_indexed": events,
        }
    )

    timeline = document.get("timeline") or []
    hosts = document.get("hosts") or []
    sources = document.get("sources") or []
    if not hosts:
        counts: Counter[str] = Counter()
        for alert in alerts:
            for host in alert.get("hosts") or []:
                counts[host] += int(alert.get("count") or 0)
        hosts = [{"name": name, "count": count} for name, count in counts.most_common()]
    if not sources:
        counts = Counter(str(alert.get("index", ["unknown"])[0]) for alert in alerts)
        sources = [{"name": name, "count": count} for name, count in counts.most_common()]

    validation_path = DOCS_DIR / "validation" / "results.json"
    validation = json.loads(validation_path.read_text(encoding="utf-8")) if validation_path.is_file() else None

    scale_path = DOCS_DIR / "validation" / "scale-results.json"
    scale = json.loads(scale_path.read_text(encoding="utf-8")) if scale_path.is_file() else None

    hunts_path = ROOT / "hunts" / "results.json"
    hunts = json.loads(hunts_path.read_text(encoding="utf-8")) if hunts_path.is_file() else None

    roadmap_path = DOCS_DIR / "roadmap.json"
    roadmap = json.loads(roadmap_path.read_text(encoding="utf-8")) if roadmap_path.is_file() else None

    response_path = ROOT / "response" / "results.json"
    response = json.loads(response_path.read_text(encoding="utf-8")) if response_path.is_file() else None

    cloud_path = ROOT / "cloud" / "results.json"
    cloud_pack = json.loads(cloud_path.read_text(encoding="utf-8")) if cloud_path.is_file() else None

    ir_path = ROOT / "cases" / "ir.json"
    ir = json.loads(ir_path.read_text(encoding="utf-8")) if ir_path.is_file() else None

    handoff_alert_path = ROOT / "integrations" / "apsis" / "alert.json"
    handoff_evidence_path = ROOT / "integrations" / "apsis" / "evidence.json"
    limen_source_path = ROOT / "integrations" / "limen" / "source.json"
    limen_alert_path = ROOT / "integrations" / "limen" / "alert.json"
    limen_evidence_path = ROOT / "integrations" / "limen" / "evidence.json"
    limen_capture_path = ROOT / "integrations" / "limen" / "capture.json"
    handoff = None
    if handoff_alert_path.is_file() and handoff_evidence_path.is_file():
        handoff_sources = [
            {
                "id": "apsis",
                "name": "Apsis",
                "role": "Cloud identity security",
                "status": "delivered",
                "statusLabel": "delivered",
                "observed": True,
                "repo": "https://github.com/Meruyert5/apsis",
                "case": "01-observed-path",
                "thesis": "Find every route from a low-privilege AWS principal to administrator, prove which ones are real, and sever them.",
                "contract": {
                    "alert": "penumbra.alert/v1",
                    "evidence": "penumbra.evidence/v1",
                    "note": "Both payloads validate against the copied schemas.",
                },
                "alert": json.loads(handoff_alert_path.read_text(encoding="utf-8")),
                "evidence": json.loads(handoff_evidence_path.read_text(encoding="utf-8")),
                "how": "Each stop is a principal. An edge is observed when CloudTrail shows the source principal acting on the target. Apsis sends the ordered edge ids; Penumbra resolves them against the manifest, then reads the cut and guardrails.",
            }
        ]
        if limen_source_path.is_file() and limen_alert_path.is_file() and limen_evidence_path.is_file():
            limen = json.loads(limen_source_path.read_text(encoding="utf-8"))
            limen["alert"] = json.loads(limen_alert_path.read_text(encoding="utf-8"))
            limen["evidence"] = json.loads(limen_evidence_path.read_text(encoding="utf-8"))
            if limen_capture_path.is_file():
                limen["capture"] = json.loads(limen_capture_path.read_text(encoding="utf-8"))
            handoff_sources.append(limen)
        handoff = {"sources": handoff_sources}

    return {
        "meta": meta,
        "severity": severity_counts,
        "alerts": alerts,
        "correlations": correlations,
        "timeline": timeline,
        "hosts": hosts,
        "sources": sources,
        "coverage": coverage,
        "cases": cases,
        "reports": reports,
        "validation": validation,
        "scale": scale,
        "hunts": hunts,
        "roadmap": roadmap,
        "response": response,
        "cloud_pack": cloud_pack,
        "ir": ir,
        "handoff": handoff,
        "pipeline": pipeline_payload(meta, alerts, correlations, cases, events),
    }


def build_html(payload: dict[str, Any], source: dict[str, str]) -> str:
    html = source["template"]
    data_json = json.dumps(payload, separators=(",", ":"), sort_keys=False).replace("</", "<\\/")
    favicon = "data:image/svg+xml," + quote(source["icon"], safe="")

    replacements = {
        "/*FONTS*/": source["fonts"],
        "/*STYLES*/": source["styles"],
        "/*SCRIPT*/": source["script"],
        "__DATA_JSON__": data_json,
        "__FAVICON__": favicon,
        "__ICON_SVG__": source["icon"],
    }
    for token, value in replacements.items():
        if token not in html:
            raise SystemExit(f"Dashboard template is missing the {token} placeholder")
        html = html.replace(token, value)
    return html


def main() -> int:
    parser = argparse.ArgumentParser(description="Render the Penumbra dashboard")
    parser.add_argument("--alerts", default=str(ALERTS_DIR / "alerts.json"))
    parser.add_argument("--rules", default=str(COMPILED_DIR / "rules.json"))
    parser.add_argument("--cases", default=str(CASES_DIR / "cases.json"))
    parser.add_argument("--out", default=str(DOCS_DIR / "index.html"))
    parser.add_argument("--open", action="store_true", help="open the report in a browser")
    args = parser.parse_args()

    source = load_dashboard_source()
    payload = build_payload(Path(args.alerts), Path(args.rules), Path(args.cases))
    html = build_html(payload, source)

    out = Path(args.out)
    ensure_dir(out.parent)
    out.write_text(html, encoding="utf-8")

    assets = ensure_dir(out.parent / "assets")
    (assets / "icon.svg").write_text(source["icon"], encoding="utf-8")
    copied = copy_case_reports(payload["cases"], out.parent)

    size_kb = len(html.encode("utf-8")) // 1024
    print(
        f"Wrote {out} ({size_kb} KB, {len(payload['alerts'])} detections, "
        f"{len(payload['correlations'])} correlations, {copied} case reports)"
    )
    print(
        f"Coverage: {payload['coverage']['covered']}/{payload['coverage']['priority']} priority techniques, "
        f"{len(payload['coverage']['gaps'])} gaps"
    )

    if args.open:
        webbrowser.open(out.resolve().as_uri())
    return 0


if __name__ == "__main__":
    sys.exit(main())
