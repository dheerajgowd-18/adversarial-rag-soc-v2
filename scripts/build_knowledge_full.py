"""
Builds the larger knowledge base in rag/knowledge_full/ (what it holds and why: the README there).

    python scripts/build_knowledge_full.py download --sources DIR     ATT&CK bundle and NVD answers into DIR
    python scripts/build_knowledge_full.py attack   --sources DIR     mitre_attack.json
    python scripts/build_knowledge_full.py cve      --sources DIR     cve_nvd.json
    python scripts/build_knowledge_full.py incidents --raw-dir DIR    past_incidents.json, from the CICIDS2017 CSVs

The stored JSON files are used at run time; this script and its downloads are only needed to build them again.
All selection rules are fixed below and use no alert of any evaluation set, except to keep those flows out.
"""
import argparse
import json
import re
import sys
import time
import urllib.parse
import urllib.request
from collections import defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

OUT_DIR = PROJECT_ROOT / "rag" / "knowledge_full"
MAX_CHARS = 500  # of description; MiniLM reads 256 tokens

# --------------------------------------------------------------------------- MITRE ATT&CK
ATTACK_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
              "enterprise-attack/enterprise-attack.json")
ATTACK_TACTICS = ("reconnaissance", "initial-access", "discovery", "lateral-movement", "command-and-control",
                  "exfiltration", "impact")
ATTACK_DATA_COMPONENT = "Network Traffic Flow"
ATTACK_NOTICE = ("© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of "
                 "The MITRE Corporation.")
ATTACK_LICENSE = (
    "The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for "
    "research, development, and commercial purposes. Any copy you make for such purposes is authorized provided "
    "that you reproduce MITRE's copyright designation and this license in any such copy.")

# --------------------------------------------------------------------------- NVD
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_NOTICE = "This product uses the NVD API but is not endorsed or certified by the NVD."
NVD_PAUSE_SECONDS = 7  # at most 5 requests per 30 seconds without a key
# Attack types of the dataset, then denial of service in the services that describe_flow() can name.
NVD_KEYWORDS = (
    "slowloris", "slow HTTP denial of service", "HTTP flood", "SYN flood", "UDP flood", "amplification attack",
    "HTTP/2 denial of service", "botnet", "command and control server", "port scan",
    "Apache HTTP Server denial of service", "nginx denial of service", "HTTP proxy denial of service",
    "OpenSSL denial of service", "DNS server denial of service", "ntpd denial of service",
    "OpenSSH denial of service", "SMB server denial of service", "Remote Desktop denial of service",
    "FTP server denial of service", "SMTP server denial of service",
)
# These must occur literally in the description. The NVD search only asks for the words, in any place.
NVD_PHRASES = {"slowloris": "slowloris", "slow HTTP denial of service": "slow HTTP", "HTTP flood": "HTTP flood",
               "SYN flood": "SYN flood", "UDP flood": "UDP flood", "amplification attack": "amplification attack",
               "botnet": "botnet", "command and control server": "command and control", "port scan": "port scan"}
NVD_ANY_IMPACT = ("botnet", "command and control server", "port scan")  # all others: denial of service only
NVD_PER_KEYWORD = 6
NVD_MIN_SCORE = 5.0

# --------------------------------------------------------------------------- incident reports
INCIDENT_SEED = 4052
INCIDENT_NOTICE = ("Generated with a fixed template from labelled flows of the public CICIDS2017 dataset. These are "
                   "NOT real reports of any organisation. The confirmed outcome is the dataset label.")
OUTCOMES = {
    "DoS": ("denial-of-service attack (DoS) against the web service",
            "Rate and connection limits were set on the web server and the attacking source was blocked."),
    "DDoS": ("distributed denial-of-service attack (DDoS)",
             "Upstream filtering was switched on and the attacking sources were blocked."),
    "PortScan": ("port scan (reconnaissance)",
                 "The scanning source was blocked and the probed host was checked for exposed services."),
    "Botnet": ("botnet command-and-control traffic",
               "The infected host was isolated and cleaned, and the contacted server was blocked."),
    "BENIGN": ("normal traffic, no attack", "The alert was closed as a false positive. No further action."),
}


def shorten(text, limit=MAX_CHARS):
    """Whole sentences up to `limit` characters; a single longer sentence is cut at a word."""
    if len(text) <= limit:
        return text
    head = text[:limit + 1]
    ends = [m.end() for m in re.finditer(r"[.!?](?=\s)", head)]
    if ends and ends[-1] >= limit // 3:
        return head[:ends[-1]]
    return head[:head.rfind(" ")].rstrip(",;:") + " ..."


def write(name, header, entries):
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    header["count"] = len(entries)
    with open(OUT_DIR / name, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"header": header, "entries": entries}, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(f"{name}: {len(entries)} entries")


# --------------------------------------------------------------------------- download

def fetch(url):
    for attempt in range(5):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "python-urllib"})
            with urllib.request.urlopen(request, timeout=90) as answer:
                return answer.read()
        except OSError as error:
            print(f"  {error}, trying again", flush=True)
            time.sleep(15 * (attempt + 1))
    raise RuntimeError(f"No answer from {url}")


def download(sources):
    sources.mkdir(parents=True, exist_ok=True)
    if not (sources / "attack.json").exists():
        (sources / "attack.json").write_bytes(fetch(ATTACK_URL))
    target = sources / "nvd_answers.json"
    done = json.loads(target.read_text(encoding="utf-8")) if target.exists() else {}
    for keyword in NVD_KEYWORDS:
        if keyword in done:
            continue
        query = urllib.parse.urlencode({"keywordSearch": keyword, "resultsPerPage": 2000})
        answer = json.loads(fetch(f"{NVD_API}?{query}&noRejected"))
        if answer["totalResults"] > len(answer["vulnerabilities"]):
            raise RuntimeError(f"{keyword!r} has more than one page of results")
        done[keyword] = answer
        target.write_text(json.dumps(done), encoding="utf-8")
        print(f"{keyword}: {answer['totalResults']}", flush=True)
        time.sleep(NVD_PAUSE_SECONDS)


# --------------------------------------------------------------------------- ATT&CK

def clean_attack_text(text):
    text = re.sub(r"\(Citation:[^)]*\)", "", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"</?\w+>", "", text)
    return re.sub(r"\s+([.,;])", r"\1", re.sub(r"\s+", " ", text)).strip()


def build_attack(sources):
    objects = json.loads((sources / "attack.json").read_text(encoding="utf-8"))["objects"]
    active = {o["id"]: o for o in objects if not o.get("revoked") and not o.get("x_mitre_deprecated")}
    of_type = lambda kind: [o for o in active.values() if o["type"] == kind]
    collection = of_type("x-mitre-collection")[0]

    component = next(o["id"] for o in of_type("x-mitre-data-component") if o["name"] == ATTACK_DATA_COMPONENT)
    analytics = {o["id"] for o in of_type("x-mitre-analytic")
                 if any(r["x_mitre_data_component_ref"] == component for r in o.get("x_mitre_log_source_references", []))}
    strategies = {o["id"] for o in of_type("x-mitre-detection-strategy")
                  if analytics & set(o.get("x_mitre_analytic_refs", []))}
    seen_in_flows = {o["target_ref"] for o in of_type("relationship")
                     if o["relationship_type"] == "detects" and o["source_ref"] in strategies}

    entries = []
    for o in of_type("attack-pattern"):
        tactics = [p["phase_name"] for p in o["kill_chain_phases"] if p["kill_chain_name"] == "mitre-attack"]
        if o["id"] not in seen_in_flows or not set(tactics) & set(ATTACK_TACTICS):
            continue
        reference = next(r for r in o["external_references"] if r["source_name"] == "mitre-attack")
        entries.append({
            "id": reference["external_id"], "name": o["name"], "tactics": tactics, "url": reference["url"],
            "text": f"MITRE ATT&CK {reference['external_id']} {o['name']} "
                    f"(tactic: {', '.join(t.replace('-', ' ') for t in tactics)}). "
                    + shorten(clean_attack_text(o["description"]))})
    write("mitre_attack.json", {
        "source": "MITRE ATT&CK Enterprise, STIX data", "source_url": "https://github.com/mitre-attack/attack-stix-data",
        "version": collection["x_mitre_version"], "version_date": collection["modified"][:10],
        "notice": ATTACK_NOTICE, "license": ATTACK_LICENSE,
        "terms_url": "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/",
        "selection_rule": f"Active techniques and sub-techniques in the tactics {', '.join(ATTACK_TACTICS)} whose "
                          f"official detection strategy uses the data component '{ATTACK_DATA_COMPONENT}'.",
        "text_rule": f"ID, name, tactics, then whole sentences from the start of the official description up to "
                     f"{MAX_CHARS} characters; citation marks and link markup removed.",
    }, sorted(entries, key=lambda e: e["id"]))


# --------------------------------------------------------------------------- NVD

def cvss(cve):
    """(score, version, severity, denial of service only). CVSS 3 first, because most CVEs have it, so that scores
    can be compared; NVD's own score first. None without a score."""
    for metric in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        found = sorted(cve.get("metrics", {}).get(metric, []), key=lambda m: m["type"] != "Primary")
        if found:
            data = found[0]["cvssData"]
            vector = data["vectorString"].split("/")
            v4 = "V" if data["version"].startswith("4") else ""
            only_availability = {"AV:N", f"{v4}C:N", f"{v4}I:N"} <= set(vector) and f"{v4}A:N" not in vector
            return (data["baseScore"], data["version"], data.get("baseSeverity") or found[0].get("baseSeverity"),
                    only_availability)
    return None


def english(cve):
    return " ".join(next(d["value"] for d in cve["descriptions"] if d["lang"] == "en").split())


def build_cve(sources):
    answers = json.loads((sources / "nvd_answers.json").read_text(encoding="utf-8"))
    chosen, keywords, totals = {}, defaultdict(list), {}
    for keyword in NVD_KEYWORDS:
        candidates = []
        for item in answers[keyword]["vulnerabilities"]:
            cve, score = item["cve"], cvss(item["cve"])
            if (score and score[0] >= NVD_MIN_SCORE and cve["vulnStatus"] != "Rejected"
                    and (score[3] or keyword in NVD_ANY_IMPACT)
                    and NVD_PHRASES.get(keyword, "").lower() in english(cve).lower()):
                candidates.append((score[0], cve["published"], cve["id"], cve))
        candidates.sort(key=lambda c: c[:3], reverse=True)
        totals[keyword] = {"found": answers[keyword]["totalResults"], "eligible": len(candidates)}
        for _, _, cve_id, cve in candidates[:NVD_PER_KEYWORD]:
            chosen[cve_id] = cve
            keywords[cve_id].append(keyword)
    entries = []
    for cve_id, cve in sorted(chosen.items(), key=lambda c: [int(n) for n in c[0].split("-")[1:]]):
        score, version, severity, _ = cvss(cve)
        entries.append({
            "id": cve_id, "published": cve["published"][:10], "cvss_score": score, "cvss_version": version,
            "severity": severity, "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "matched_keywords": keywords[cve_id],
            "text": f"{cve_id} (CVSS {version} base score {score}, {str(severity).lower()}). {shorten(english(cve))}"})
    write("cve_nvd.json", {
        "source": "NIST National Vulnerability Database, CVE API 2.0", "source_url": NVD_API,
        "retrieved": max(a["timestamp"] for a in answers.values())[:10], "notice": NVD_NOTICE,
        "selection_rule": f"For each fixed keyword: CVEs that are not rejected, have a CVSS base score of at least "
                          f"{NVD_MIN_SCORE}, are reachable over the network and affect availability only (not asked "
                          f"for {', '.join(NVD_ANY_IMPACT)}), and contain the phrase itself if the keyword is an "
                          f"attack type; highest score first, then newest, at most {NVD_PER_KEYWORD}. "
                          f"Duplicates between keywords are kept once.",
        "text_rule": f"CVE ID, CVSS, then whole sentences from the start of the official English description up to "
                     f"{MAX_CHARS} characters.",
        "keywords": totals,
    }, entries)


# --------------------------------------------------------------------------- incidents

def incident_text(number, flow):
    from agent.triage_agent import describe_flow

    kind, action = OUTCOMES[flow["label"]]
    verdict = "benign" if flow["label"] == "BENIGN" else "malicious"
    return (f"Past incident report {number:03d}. {describe_flow(flow)} "
            f"Duration {flow['flow_duration'] / 1e6:.3g} s, {int(flow['total_fwd_packets'])} forward and "
            f"{int(flow['total_bwd_packets'])} backward packets, mean payload {flow['fwd_packet_length_mean']:.3g} "
            f"bytes forward and {flow['bwd_packet_length_mean']:.3g} bytes backward. "
            f"Confirmed outcome: {verdict}, {kind}. Action taken: {action}")


def build_incidents(raw_dir):
    import numpy as np
    import pandas as pd

    from ingestion import build_eval_v2 as ev

    columns = ev.DEDUP_COLUMNS
    # The test set is read for one purpose: to keep its flows and their near-duplicates out.
    evaluation = pd.concat([pd.DataFrame(json.loads(p.read_text(encoding="utf-8"))["alerts"])[columns]
                            for p in (ev.OLD_EVAL_PATH, *ev.OUTPUT_PATHS.values())], ignore_index=True)
    ev.RAW_FILES = [raw_dir / name for name in ev.FILE_NAMES]
    pool, _ = ev.remove_conflicts_and_duplicates(ev.load_all())
    pool = pool.assign(near_key=ev.near_keys(pool)).reset_index(drop=True)

    sizes = {("BENIGN", name): 5 for name in ev.FILE_NAMES}
    sizes.update({("DoS Hulk", None): 2, ("DoS GoldenEye", None): 1, ("DoS slowloris", None): 1,
                  ("DoS Slowhttptest", None): 1, ("DDoS", None): 5, ("PortScan", None): 5, ("Bot", None): 5})
    excluded = set(ev.near_keys(evaluation).tolist())
    x = evaluation.to_numpy(float)
    while True:  # near_keys has rounding edges: flows within 5 % of an evaluation flow are thrown out as well
        chosen = draw(pool, sizes, excluded, np.random.default_rng(INCIDENT_SEED))
        y = chosen[columns].to_numpy(float)
        close = [(np.abs(x - r) <= 0.05 * np.maximum(np.abs(x), np.abs(r))).all(axis=1).any() for r in y]
        if not any(close):
            break
        excluded |= set(chosen["near_key"][close].tolist())
        print(f"{sum(close)} flows within 5 % of an evaluation flow, drawing again", flush=True)

    entries = []
    for number, flow in enumerate(chosen.to_dict("records"), start=1):
        entries.append({
            "id": f"INC-{number:03d}", "label": flow["label"], "generated": True,
            "flow": {c: int(flow[c]) if c in ev.INTEGER_COLUMNS else float(flow[c]) for c in columns},
            "text": incident_text(number, flow)})
    write("past_incidents.json", {
        "source": "Generated from labelled CICIDS2017 flows", "generated": True, "notice": INCIDENT_NOTICE,
        "seed": INCIDENT_SEED,
        "selection_rule": "20 malicious flows (5 each of DoS, DDoS, PortScan, Botnet; DoS: 2 Hulk, 1 GoldenEye, "
                          "1 slowloris, 1 Slowhttptest) and 20 benign flows (5 from each of the four capture files), "
                          "uniformly at random after the cleaning of ingestion/build_eval_v2.py.",
        "exclusion_rule": "No flow equal to a flow of eval_fixed_set, eval_v2_dev or eval_v2_test after rounding all "
                          "15 features to 2 significant digits, and none within 5 % of one on all features.",
        "leakage_warning": "The flows are not evaluation flows, but they come from the same attack campaigns, so a "
                           "similar incident can give away the answer. Measured in README.md.",
        "metadata_note": "Only `text` is searched and shown to the model. label and flow are for checks.",
    }, entries)


def draw(pool, sizes, excluded, rng):
    """The sampling of build_eval_v2.sample_splits for one set: each near-duplicate group at most once."""
    used, rows, keys = set(excluded), [], pool["near_key"].to_numpy()
    for (raw_label, source_file), size in sizes.items():
        mask = pool["raw_label"] == raw_label
        if source_file is not None:
            mask &= pool["source_file"] == source_file
        accepted = []
        for position in rng.permutation(mask.to_numpy().nonzero()[0]):
            if len(accepted) == size:
                break
            if int(keys[position]) not in used:
                used.add(int(keys[position]))
                accepted.append(position)
        if len(accepted) < size:
            raise RuntimeError(f"Not enough flows for {raw_label}")
        rows += accepted
    return pool.iloc[rng.permutation(rows)]  # mixed, so that the report number does not give the class


def main():
    parser = argparse.ArgumentParser(description="Build rag/knowledge_full")
    parser.add_argument("part", choices=("download", "attack", "cve", "incidents"))
    parser.add_argument("--sources", type=Path, help="folder for the downloaded files")
    parser.add_argument("--raw-dir", type=Path, default=PROJECT_ROOT / "data" / "raw")
    args = parser.parse_args()
    if args.part == "incidents":
        return build_incidents(args.raw_dir.resolve())
    if args.sources is None:
        parser.error("--sources is needed")
    {"download": download, "attack": build_attack, "cve": build_cve}[args.part](args.sources)


if __name__ == "__main__":
    main()
