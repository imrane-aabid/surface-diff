#!/usr/bin/env python3
"""SurfaceDiff — Détecteur passif de dérive de surface d'exposition (OSINT défensif)."""

import argparse
import datetime
import json
import pathlib
import urllib.error
import urllib.parse
import urllib.request


def fetch_json(url: str, timeout: int = 12) -> object:
    """Récupère un flux JSON public via HTTPS (passif)."""
    req = urllib.request.Request(url, headers={"User-Agent": "SurfaceDiff/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def query_crt_sh(domain: str) -> list[str]:
    """Interroge Certificate Transparency (crt.sh) pour lister les noms publiés."""
    url = f"https://crt.sh/?q={urllib.parse.quote('%.' + domain)}&output=json"
    try:
        data = fetch_json(url, timeout=15)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return []
    names: set[str] = set()
    if isinstance(data, list):
        for entry in data:
            raw = str(entry.get("name_value", ""))
            for line in raw.splitlines():
                clean = line.strip().lower().lstrip("*.")
                if clean and domain.lower() in clean:
                    names.add(clean)
    return sorted(names)


def query_dns_doh(domain: str, rtype: str) -> list[str]:
    """Interroge les enregistrements DNS publics via DNS-over-HTTPS (Google DoH)."""
    url = f"https://dns.google/resolve?name={urllib.parse.quote(domain)}&type={rtype}"
    try:
        data = fetch_json(url, timeout=10)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return []
    answers = data.get("Answer", []) if isinstance(data, dict) else []
    return sorted({str(a.get("data", "")).strip() for a in answers if a.get("data")})


def collect_snapshot(domain: str) -> dict:
    """Collecte une photographie passive complète d'un domaine."""
    return {
        "domain": domain,
        "collected_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "subdomains_crt": query_crt_sh(domain),
        "dns": {
            "A": query_dns_doh(domain, "A"),
            "MX": query_dns_doh(domain, "MX"),
            "TXT": query_dns_doh(domain, "TXT"),
            "DMARC": query_dns_doh(f"_dmarc.{domain}", "TXT"),
            "CAA": query_dns_doh(domain, "CAA"),
        },
    }


def compute_diff(baseline: dict, current: dict) -> dict:
    """Calcule uniquement les écarts entre la référence et l'état actuel."""
    base_subs = set(baseline.get("subdomains_crt", []))
    curr_subs = set(current.get("subdomains_crt", []))

    dns_changes: dict[str, dict[str, list[str]]] = {}
    base_dns = baseline.get("dns", {})
    curr_dns = current.get("dns", {})
    for rtype in sorted(set(base_dns.keys()) | set(curr_dns.keys())):
        b_set = set(base_dns.get(rtype, []))
        c_set = set(curr_dns.get(rtype, []))
        added = sorted(c_set - b_set)
        removed = sorted(b_set - c_set)
        if added or removed:
            dns_changes[rtype] = {"added": added, "removed": removed}

    return {
        "domain": current.get("domain", baseline.get("domain", "inconnu")),
        "baseline_date": baseline.get("collected_at", "inconnue"),
        "current_date": current.get("collected_at", "inconnue"),
        "subdomains_added": sorted(curr_subs - base_subs),
        "subdomains_removed": sorted(base_subs - curr_subs),
        "dns_changes": dns_changes,
    }


def render_markdown(diff: dict) -> str:
    """Formate le diff en rapport Markdown exploitable pour un ticket SOC/Infra."""
    lines = [
        f"# Rapport SurfaceDiff — `{diff['domain']}`",
        "",
        f"- **Référence** : `{diff['baseline_date']}`",
        f"- **Contrôle** : `{diff['current_date']}`",
        "",
        "## 1. Sous-domaines (Certificate Transparency)",
    ]
    if not diff["subdomains_added"] and not diff["subdomains_removed"]:
        lines.append("- Aucun changement détecté.")
    else:
        for s in diff["subdomains_added"]:
            lines.append(f"- `[+]` Nouveau sous-domaine : `{s}`")
        for s in diff["subdomains_removed"]:
            lines.append(f"- `[-]` Sous-domaine disparu : `{s}`")

    lines.extend(["", "## 2. Enregistrements DNS (A, MX, TXT, DMARC, CAA)"])
    if not diff["dns_changes"]:
        lines.append("- Aucun changement DNS détecté.")
    else:
        for rtype, chg in diff["dns_changes"].items():
            for val in chg["added"]:
                lines.append(f"- `[+]` **{rtype}** ajouté : `{val}`")
            for val in chg["removed"]:
                lines.append(f"- `[-]` **{rtype}** supprimé : `{val}`")

    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="SurfaceDiff — OSINT passif différentiel")
    parser.add_argument("--domain", help="Domaine cible autorisé (ex: exemple.fr)")
    parser.add_argument("--baseline", help="Enregistrer la photo de référence dans ce fichier JSON")
    parser.add_argument("--compare", help="Comparer l'état actuel avec ce fichier baseline JSON")
    parser.add_argument("--out", help="Chemin du rapport Markdown de sortie")
    parser.add_argument("--demo", action="store_true", help="Exécuter une démonstration hors-ligne sur données fictives")
    args = parser.parse_args()

    if args.demo:
        root = pathlib.Path(__file__).resolve().parent
        base = json.loads((root / "examples" / "baseline-demo.json").read_text(encoding="utf-8"))
        curr = json.loads((root / "examples" / "current-demo.json").read_text(encoding="utf-8"))
        report = render_markdown(compute_diff(base, curr))
        print(report)
        return 0

    if not args.domain:
        parser.error("--domain est requis (sauf avec --demo).")

    current = collect_snapshot(args.domain)
    if args.baseline:
        out_path = pathlib.Path(args.baseline)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(current, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"Baseline enregistrée : {out_path}")
        return 0

    if args.compare:
        base = json.loads(pathlib.Path(args.compare).read_text(encoding="utf-8"))
        report = render_markdown(compute_diff(base, current))
        if args.out:
            pathlib.Path(args.out).write_text(report, encoding="utf-8")
            print(f"Rapport généré : {args.out}")
        else:
            print(report)
        return 0

    parser.error("Spécifiez --baseline, --compare ou --demo.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
