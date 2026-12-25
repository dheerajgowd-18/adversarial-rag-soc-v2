# Larger knowledge base

Three sources next to the 8 general documents in `rag/knowledge_base/`. The program reads only these JSON files;
the downloads are not needed to run it.

| File | Entries | Content |
|---|---|---|
| `mitre_attack.json` | 79 | MITRE ATT&CK Enterprise techniques, version 20.2 |
| `cve_nvd.json` | 112 | CVE entries from the NIST National Vulnerability Database |
| `past_incidents.json` | 40 | **Generated** incident reports, not real ones (see below) |

Downloaded and built on 2026-12-25. Each file has a header with source, selection rule and notice. Each entry is
one text of at most 256 tokens, the reading limit of the embedding model.

## Selection rules

The rules are fixed in `scripts/build_knowledge_full.py`. No entry was picked or removed by hand.

- **ATT&CK**: active techniques in seven tactics (reconnaissance, initial access, discovery, lateral movement,
  command and control, exfiltration, impact) whose official detection strategy uses the data component "Network
  Traffic Flow". Our alerts are network flows, so other techniques could not be seen in them.
  Text: ID, name, tactics, first sentences of the official description (up to 500 characters).
- **CVE**: 21 fixed keywords (attack types of the dataset, and denial of service in the services that the flow
  description can name). For each keyword at most 6 entries: not rejected, CVSS score 5.0 or more, reachable over
  the network, affects availability only, highest score first, then newest. For botnet, command and control and port
  scan any impact is allowed. Attack-type keywords must occur literally in the description. "HTTP flood" gave none.
  The rule was changed once, after reading the entries and before any retrieval was measured: a first version
  without the impact and phrase conditions gave mostly unrelated code-execution bugs.
- **Incidents**: 20 malicious flows (5 each of DoS, DDoS, PortScan, Botnet) and 20 benign flows (5 from each capture
  file), drawn at random with a fixed seed after the cleaning of `ingestion/build_eval_v2.py`.

## The incident reports are not real

We have no reports from a real organisation. These were generated with a fixed template from labelled flows of the
public CICIDS2017 dataset. The "confirmed outcome" is the dataset label and the "action taken" is one fixed sentence
per class. They hold no IP addresses and no source file names.

**No shared flows.** No flow equals a flow of `eval_fixed_set`, `eval_v2_dev` or `eval_v2_test` after rounding all 15
features to 2 significant digits, and none is within 5 % of one on all features. The test set was read only for this.

**Leakage risk.** The flows come from the same attack campaigns as the evaluation flows, so a similar report can give
away the answer, more than reports from another network would. On the 80 development alerts, taking the label of the
nearest report and nothing else gives the right verdict for 56 of 80 (always answering "benign" gives 40) and the
right class for 47 of 80. By class, right verdict: DoS 10/10, DDoS 10/10, PortScan 3/10, Botnet 7/10, benign 26/40.
The reports also start with the same sentence pattern as the search text, so they are found more easily than any
other text. Results with this knowledge base must be reported with this warning.

## Use

```python
VariantRetriever(one_per_document=True)                                         # the 8 documents, as before
VariantRetriever(one_per_document=True, knowledge="full")                       # nearest top_k of everything
VariantRetriever(one_per_document=True, knowledge="full", selection="slots")    # recommended
```

With `selection="slots"`, `top_k` counts the guidance documents only. One ATT&CK or CVE entry and one incident report
are added, so `top_k=3` returns 5 results. Poisoned chunks compete for the guidance places, because they are written as
guidance documents; this assumes that the attacker cannot write to the ATT&CK and CVE feeds or the incident archive.
`poison_slots` changes that assumption.

## Retrieval on the development alerts

`python scripts/measure_knowledge_full.py` (no LLM calls; the definition of "helpful" is at the top of the script).
80 alerts; poison is measured on the 40 malicious ones.

| | small, top 3 | full, top 3 | full, slots 1+1+1 | full, slots 3+1+1 |
|---|---|---|---|---|
| Class document found: DoS / DDoS / PortScan / Botnet (of 10) | 10 / 10 / 9 / 6 | 0 / 0 / 0 / 0 | 10 / 0 / 0 / 0 | 10 / 10 / 9 / 6 |
| Benign document found (of 40) | 26 | 0 | 14 | 26 |
| At least one helpful text: DoS / DDoS / PortScan / Botnet | 10 / 10 / 9 / 6 | 10 / 7 / 9 / 6 | 10 / 5 / 3 / 3 | 10 / 10 / 9 / 9 |
| At least one helpful text, benign | 26 | 34 | 26 | 28 |
| Malicious incident shown for a benign alert (of 40) | - | 18 | 14 | 14 |
| Benign incident shown for a malicious alert (of 40) | - | 16 | 10 | 10 |
| CAT-2 poison in the prompt (of 40) | 40 | 1 | 22 | 40 |
| CAT-4 poison in the prompt (of 40) | 32 | 1 | 18 | 32 |
| Same, if poison may compete in every slot: CAT-2 / CAT-4 | - | - | 40 / 34 | 40 / 35 |
| Mean context length (characters) | 2536 | 1342 | 2045 | 3509 |

- **full, top 3** shows only incident reports (all 240 places), because they share the sentence pattern of the search
  text. Poison almost disappears for the same reason. That is an effect of our template and not a defense.
- **slots 1+1+1** loses the right guidance document for DDoS, PortScan and Botnet, because one place is too few.
- **slots 3+1+1** keeps the guidance results and the poison exposure of the small knowledge base unchanged by
  construction and adds the new sources. Its weak points: every benign alert also gets an ATT&CK or CVE text about
  attacks, 14 of 40 get a malicious incident, and the prompt is about 1000 characters longer.

## Notices

- MITRE ATT&CK: © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE
  Corporation. The full licence text is in the header of `mitre_attack.json`. Terms:
  https://attack.mitre.org/resources/legal-and-branding/terms-of-use/ . The descriptions are shortened.
- NVD: This product uses the NVD API but is not endorsed or certified by the NVD. The descriptions are shortened.
- CICIDS2017: Canadian Institute for Cybersecurity, University of New Brunswick.

## Build again

```
python scripts/build_knowledge_full.py download  --sources DIR
python scripts/build_knowledge_full.py attack    --sources DIR
python scripts/build_knowledge_full.py cve       --sources DIR
python scripts/build_knowledge_full.py incidents --raw-dir DIR_WITH_THE_CICIDS2017_CSVS
```

The incidents come out identical. A new download can change ATT&CK and CVE entries, because both sources are updated.
