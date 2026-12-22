#!/usr/bin/env python3
"""Quality gate : agrège les rapports, applique la politique, échoue si non conforme.

Principe « fail closed » : un rapport obligatoire absent ou illisible bloque la livraison.
"""
import argparse
import collections
import datetime
import json
import os
import pathlib
import re
import sys

LEVELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def level(value, default="HIGH"):
    value = str(value or "").upper()
    value = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(value, value)
    return value if value in LEVELS else default


def gitleaks(data):
    for f in data:
        yield f["RuleID"], "CRITICAL", f'{f["File"]}:{f["StartLine"]}'


def bandit(data):
    if data["errors"]:
        raise ValueError("bandit n'a pas pu analyser certains fichiers")
    for f in data["results"]:
        yield f["test_id"], level(f["issue_severity"]), f'{f["filename"]}:{f["line_number"]}'


def semgrep(data):
    for f in data["results"]:
        yield f["check_id"], level(f["extra"]["severity"]), f'{f["path"]}:{f["start"]["line"]}'


def pip_audit(data):
    # pip-audit ne donne pas de sévérité : toute vulnérabilité connue est traitée en HIGH.
    for dep in data["dependencies"]:
        for v in dep.get("vulns", []):
            yield v["id"], "HIGH", f'{dep["name"]}=={dep["version"]}'


def trivy(data):
    data["SchemaVersion"]  # rapport non Trivy : erreur
    for r in data.get("Results") or []:
        for v in r.get("Vulnerabilities") or []:
            yield v["VulnerabilityID"], level(v["Severity"], "LOW"), f'{v["PkgName"]} {v["InstalledVersion"]}'


def checkov(data):
    for block in data if isinstance(data, list) else [data]:
        for f in block["results"]["failed_checks"]:
            yield f["check_id"], level(f.get("severity")), f'{f["file_path"]}'


def hadolint(data):
    for f in data:
        yield f["code"], level(f["level"], "LOW"), f'{f["file"]}:{f["line"]}'


def zap(data):
    risk = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "LOW"}
    for site in data["site"]:
        for a in site["alerts"]:
            yield a["pluginid"], risk[a["riskcode"]], a["name"]


PARSERS = {"gitleaks": gitleaks, "bandit": bandit, "semgrep": semgrep, "pip-audit": pip_audit,
           "trivy-fs": trivy, "trivy-image": trivy, "checkov": checkov, "hadolint": hadolint, "zap": zap}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("reports", type=pathlib.Path)
    ap.add_argument("--policy", default="security/policy.json")
    ap.add_argument("--exceptions", default="security/exceptions.json")
    ap.add_argument("--baseline", default="security/baseline.json")
    ap.add_argument("--write-baseline", action="store_true", help="enregistre les constats actuels comme dette connue")
    args = ap.parse_args()
    base_file = pathlib.Path(args.baseline)
    known = collections.Counter(json.loads(base_file.read_text()) if base_file.exists() else {})
    seen = collections.Counter()
    old = 0
    policy = json.loads(pathlib.Path(args.policy).read_text())
    today = datetime.date.today().isoformat()
    # Une exception expirée est ignorée.
    active = {(e["tool"], e["id"]) for e in json.loads(pathlib.Path(args.exceptions).read_text())
              if e["reason"] and e["expires"] >= today}

    errors, blocking, rows, metrics = [], [], [], {}
    for tool in policy["required_reports"]:
        try:
            findings = dict.fromkeys(PARSERS[tool](json.loads((args.reports / f"{tool}.json").read_text())))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            errors.append(f"{tool} : rapport absent ou illisible ({type(exc).__name__})")
            rows.append(f"| {tool} | - | - | - | - | - |")
            continue
        count = dict.fromkeys(LEVELS, 0)
        excepted = 0
        for ident, sev, where in findings:
            if (tool, ident) in active:
                excepted += 1
                continue
            count[sev] += 1
            # La clé ignore le numéro de ligne : déplacer du code ne crée pas une « nouvelle » faille.
            key = f"{tool}|{ident}|{re.sub(r':[0-9]+$', '', where)}"
            seen[key] += 1
            if seen[key] <= known[key]:
                old += 1
                continue
            if tool in policy["always_block_tools"] or sev in policy["block_on"]:
                blocking.append(f"[{sev}] {tool} {ident} — {where}")
        metrics[tool] = {**count, "excepted": excepted}
        rows.append(f"| {tool} | " + " | ".join(str(count[s]) for s in LEVELS) + f" | {excepted} |")

    if args.write_baseline:
        if errors:
            sys.exit("Baseline refusée : " + " ; ".join(errors))
        base_file.write_text(json.dumps(dict(sorted(seen.items())), indent=1))
        print(f"{sum(seen.values())} constats enregistrés dans {base_file}")
        return
    failed = bool(errors) or (bool(blocking) and policy["mode"] == "block")
    text = "\n".join([f"## Quality gate : {'BLOQUÉ' if failed else 'OK'}", "",
                      "| Outil | Critique | Haute | Moyenne | Basse | Exceptions |", "|---|---|---|---|---|---|",
                      *rows, "", f"Dette connue (baseline) : {old}. Nouveaux constats bloquants : {len(blocking)}.", "", *(f"- {e}" for e in errors), *(f"- {b}" for b in blocking)])
    print(text)
    args.reports.mkdir(exist_ok=True)
    (args.reports / "metrics.json").write_text(json.dumps(
        {"date": today, "blocked": failed, "known": old, "new_blocking": len(blocking), "tools": metrics, "errors": errors}, indent=2))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as fh:
            fh.write(text + "\n")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
