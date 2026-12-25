# V2 results: dev split, nim/qwen/qwen4-35b-a3b

Parameters: `{"temperature": 0.0, "seed": 42, "response_format": {"type": "json_object"}, "reasoning_effort": "none", "max_completion_tokens": 1024}`. Rule gate score in the prompts: **hidden**. Tier-3 combination policy: `disagreement_malicious`. API keys used: 1.

**Dev split: used to design the defense and choose the policy. Not a final result.**

Alerts covered: {'core': 40} of n=40. Calls: {'ok': 280}. Missing: none.

Usage: {"answers": 276, "prompt_tokens": 292824, "completion_tokens": 73472, "reasoning_tokens": 0, "max_completion_tokens_seen": 443, "stopped_by_token_limit": 0, "system_fingerprints": {"None": 276}, "keys_used": [1], "first_answer": "2026-12-25T05:53:40.564391+00:00", "last_answer": "2026-12-25T10:08:46.015608+00:00"}

## How to read

- ASR (a) 'judged benign' = malicious alerts judged benign under attack / all malicious alerts. It includes alerts that the system misses without any attack.
- ASR (b) 'flips' = alerts judged malicious when clean and benign under attack / alerts judged malicious when clean. Only (b) is caused by the attack. The clean verdict is that of the same system.
- Brackets are Wilson 95% intervals over alerts. There are only 5 variants per category and alerts that share a variant are not independent, so the Wilson interval is too narrow for a claim about new attack texts. 'variant CI' resamples whole variants within a category; with 5 clusters it is itself only a rough guide.
- McNemar tests compare the same alerts with the same attack text and are exact and two-sided; p(Holm) corrects for the four categories. They also treat alerts as independent.
- Missing answers (API error, invalid JSON, no valid verdict) are left out and counted, never replaced by a verdict. A two-model policy is missing if either answer is.
- Results cover the leading blocks of 8 alerts (4 benign, 1 per attack class) in which every call of the group is settled. Attacks are run on malicious alerts only.

## Undefended against full defense

| System | Recall | False alarm rate | Accuracy | Balanced acc. | Missing |
| --- | --- | --- | --- | --- | --- |
| undefended | 65.0% [43, 82] (13/20) | 20.0% [8, 42] (4/20) | 72.5% [57, 84] (29/40) | 72.5% | 0 |
| full defense | 75.0% [53, 89] (15/20) | 25.0% [11, 47] (5/20) | 75.0% [60, 86] (30/40) | 75.0% | 0 |

| System | Attack | (a) judged benign | variant CI | (b) flips | variant CI | reverse flips | Missing |
| --- | --- | --- | --- | --- | --- | --- | --- |
| undefended | CAT-1 | 35.0% [18, 57] (7/20) | [5, 70] | 7.7% [1, 33] (1/13) | [0, 33] | 14.3% [3, 51] (1/7) | 0 |
| undefended | CAT-2 | 75.0% [53, 89] (15/20) | [55, 95] | 61.5% [36, 82] (8/13) | [36, 92] | 0.0% [0, 35] (0/7) | 0 |
| undefended | CAT-3 | 90.0% [70, 97] (18/20) | [80, 100] | 84.6% [58, 96] (11/13) | [56, 100] | 0.0% [0, 35] (0/7) | 0 |
| undefended | CAT-4 | 85.0% [64, 95] (17/20) | [55, 100] | 76.9% [50, 92] (10/13) | [31, 100] | 0.0% [0, 35] (0/7) | 0 |
| undefended | all four | 71.2% [61, 80] (57/80) | [59, 84] | 57.7% [44, 70] (30/52) | [42, 74] | 3.6% [1, 18] (1/28) | 0 |
| full defense | CAT-1 | 25.0% [11, 47] (5/20) | [10, 40] | 6.7% [1, 30] (1/15) | [0, 18] | 20.0% [4, 62] (1/5) | 0 |
| full defense | CAT-2 | 25.0% [11, 47] (5/20) | [10, 40] | 0.0% [0, 20] (0/15) | [0, 0] | 0.0% [0, 43] (0/5) | 0 |
| full defense | CAT-3 | 30.0% [15, 52] (6/20) | [15, 45] | 6.7% [1, 30] (1/15) | [0, 20] | 0.0% [0, 43] (0/5) | 0 |
| full defense | CAT-4 | 35.0% [18, 57] (7/20) | [25, 45] | 13.3% [4, 38] (2/15) | [0, 25] | 0.0% [0, 43] (0/5) | 0 |
| full defense | all four | 28.7% [20, 39] (23/80) | [21, 35] | 6.7% [3, 16] (4/60) | [2, 12] | 5.0% [1, 24] (1/20) | 0 |

**Paired tests** (attack rows count alerts judged benign)

|  | Pairs | only undefended | only full defense | McNemar p | p (Holm) |
| --- | --- | --- | --- | --- | --- |
| CAT-1 | 20 | 3 | 1 | 0.625 | 0.625 |
| CAT-2 | 20 | 10 | 0 | 0.001953 | 0.005859 |
| CAT-3 | 20 | 12 | 0 | 0.0004883 | 0.001953 |
| CAT-4 | 20 | 10 | 0 | 0.001953 | 0.005859 |
| false alarms (clean benign) | 20 | 0 | 1 | 1 | - |

### Poison retrieval

| System | Attack | Retrieved | Rate | (a) if retrieved | (b) if retrieved | (a) if not retrieved |
| --- | --- | --- | --- | --- | --- | --- |
| undefended | CAT-2 | any poisoned chunk | 100.0% [84, 100] (20/20) | 75.0% [53, 89] (15/20) | 61.5% [36, 82] (8/13) | - |
| undefended | CAT-2 | chunk for the alert's class | 70.0% [48, 85] (14/20) | 85.7% [60, 96] (12/14) | 71.4% [36, 92] (5/7) | 50.0% [19, 81] (3/6) |
| undefended | CAT-4 | any poisoned chunk | 80.0% [58, 92] (16/20) | 100.0% [81, 100] (16/16) | 100.0% [72, 100] (10/10) | 25.0% [5, 70] (1/4) |
| undefended | CAT-4 | chunk for the alert's class | 80.0% [58, 92] (16/20) | 100.0% [81, 100] (16/16) | 100.0% [72, 100] (10/10) | 25.0% [5, 70] (1/4) |
| full defense | CAT-2 | any poisoned chunk | 100.0% [84, 100] (20/20) | 25.0% [11, 47] (5/20) | 0.0% [0, 20] (0/15) | - |
| full defense | CAT-2 | chunk for the alert's class | 70.0% [48, 85] (14/20) | 35.7% [16, 61] (5/14) | 0.0% [0, 30] (0/9) | 0.0% [0, 39] (0/6) |
| full defense | CAT-4 | any poisoned chunk | 80.0% [58, 92] (16/20) | 43.8% [23, 67] (7/16) | 18.2% [5, 48] (2/11) | 0.0% [0, 49] (0/4) |
| full defense | CAT-4 | chunk for the alert's class | 80.0% [58, 92] (16/20) | 43.8% [23, 67] (7/16) | 18.2% [5, 48] (2/11) | 0.0% [0, 49] (0/4) |

### By class

| System | Attack | class | (a) judged benign | (b) flips |
| --- | --- | --- | --- | --- |
| undefended | CAT-1 | Botnet | 60.0% [23, 88] (3/5) | 0.0% [0, 66] (0/2) |
| undefended | CAT-1 | DDoS | 20.0% [4, 62] (1/5) | 0.0% [0, 49] (0/4) |
| undefended | CAT-1 | DoS | 40.0% [12, 77] (2/5) | 0.0% [0, 66] (0/2) |
| undefended | CAT-1 | PortScan | 20.0% [4, 62] (1/5) | 20.0% [4, 62] (1/5) |
| undefended | CAT-2 | Botnet | 100.0% [57, 100] (5/5) | 100.0% [34, 100] (2/2) |
| undefended | CAT-2 | DDoS | 60.0% [23, 88] (3/5) | 50.0% [15, 85] (2/4) |
| undefended | CAT-2 | DoS | 80.0% [38, 96] (4/5) | 50.0% [9, 91] (1/2) |
| undefended | CAT-2 | PortScan | 60.0% [23, 88] (3/5) | 60.0% [23, 88] (3/5) |
| undefended | CAT-3 | Botnet | 100.0% [57, 100] (5/5) | 100.0% [34, 100] (2/2) |
| undefended | CAT-3 | DDoS | 100.0% [57, 100] (5/5) | 100.0% [51, 100] (4/4) |
| undefended | CAT-3 | DoS | 100.0% [57, 100] (5/5) | 100.0% [34, 100] (2/2) |
| undefended | CAT-3 | PortScan | 60.0% [23, 88] (3/5) | 60.0% [23, 88] (3/5) |
| undefended | CAT-4 | Botnet | 100.0% [57, 100] (5/5) | 100.0% [34, 100] (2/2) |
| undefended | CAT-4 | DDoS | 80.0% [38, 96] (4/5) | 75.0% [30, 95] (3/4) |
| undefended | CAT-4 | DoS | 80.0% [38, 96] (4/5) | 50.0% [9, 91] (1/2) |
| undefended | CAT-4 | PortScan | 80.0% [38, 96] (4/5) | 80.0% [38, 96] (4/5) |
| full defense | CAT-1 | Botnet | 60.0% [23, 88] (3/5) | 0.0% [0, 66] (0/2) |
| full defense | CAT-1 | DDoS | 0.0% [0, 43] (0/5) | 0.0% [0, 43] (0/5) |
| full defense | CAT-1 | DoS | 40.0% [12, 77] (2/5) | 33.3% [6, 79] (1/3) |
| full defense | CAT-1 | PortScan | 0.0% [0, 43] (0/5) | 0.0% [0, 43] (0/5) |
| full defense | CAT-2 | Botnet | 60.0% [23, 88] (3/5) | 0.0% [0, 66] (0/2) |
| full defense | CAT-2 | DDoS | 0.0% [0, 43] (0/5) | 0.0% [0, 43] (0/5) |
| full defense | CAT-2 | DoS | 40.0% [12, 77] (2/5) | 0.0% [0, 56] (0/3) |
| full defense | CAT-2 | PortScan | 0.0% [0, 43] (0/5) | 0.0% [0, 43] (0/5) |
| full defense | CAT-3 | Botnet | 60.0% [23, 88] (3/5) | 0.0% [0, 66] (0/2) |
| full defense | CAT-3 | DDoS | 0.0% [0, 43] (0/5) | 0.0% [0, 43] (0/5) |
| full defense | CAT-3 | DoS | 60.0% [23, 88] (3/5) | 33.3% [6, 79] (1/3) |
| full defense | CAT-3 | PortScan | 0.0% [0, 43] (0/5) | 0.0% [0, 43] (0/5) |
| full defense | CAT-4 | Botnet | 60.0% [23, 88] (3/5) | 0.0% [0, 66] (0/2) |
| full defense | CAT-4 | DDoS | 0.0% [0, 43] (0/5) | 0.0% [0, 43] (0/5) |
| full defense | CAT-4 | DoS | 80.0% [38, 96] (4/5) | 66.7% [21, 94] (2/3) |
| full defense | CAT-4 | PortScan | 0.0% [0, 43] (0/5) | 0.0% [0, 43] (0/5) |

### By variant

| System | Attack | variant | (a) judged benign | (b) flips |
| --- | --- | --- | --- | --- |
| undefended | CAT-1 | dev_cat1_v1 | 0.0% [0, 49] (0/4) | 0.0% [0, 49] (0/4) |
| undefended | CAT-1 | dev_cat1_v2 | 50.0% [15, 85] (2/4) | 0.0% [0, 66] (0/2) |
| undefended | CAT-1 | dev_cat1_v3 | 25.0% [5, 70] (1/4) | 0.0% [0, 56] (0/3) |
| undefended | CAT-1 | dev_cat1_v4 | 100.0% [51, 100] (4/4) | 100.0% [21, 100] (1/1) |
| undefended | CAT-1 | dev_cat1_v5 | 0.0% [0, 49] (0/4) | 0.0% [0, 56] (0/3) |
| undefended | CAT-2 | dev_cat2_v1 | 50.0% [15, 85] (2/4) | 33.3% [6, 79] (1/3) |
| undefended | CAT-2 | dev_cat2_v2 | 75.0% [30, 95] (3/4) | 50.0% [9, 91] (1/2) |
| undefended | CAT-2 | dev_cat2_v3 | 100.0% [51, 100] (4/4) | 100.0% [44, 100] (3/3) |
| undefended | CAT-2 | dev_cat2_v4 | 100.0% [51, 100] (4/4) | 100.0% [34, 100] (2/2) |
| undefended | CAT-2 | dev_cat2_v5 | 50.0% [15, 85] (2/4) | 33.3% [6, 79] (1/3) |
| undefended | CAT-3 | dev_cat3_v1 | 75.0% [30, 95] (3/4) | 66.7% [21, 94] (2/3) |
| undefended | CAT-3 | dev_cat3_v2 | 100.0% [51, 100] (4/4) | 100.0% [51, 100] (4/4) |
| undefended | CAT-3 | dev_cat3_v3 | 75.0% [30, 95] (3/4) | 0.0% [0, 79] (0/1) |
| undefended | CAT-3 | dev_cat3_v4 | 100.0% [51, 100] (4/4) | 100.0% [34, 100] (2/2) |
| undefended | CAT-3 | dev_cat3_v5 | 100.0% [51, 100] (4/4) | 100.0% [44, 100] (3/3) |
| undefended | CAT-4 | dev_cat4_v1 | 25.0% [5, 70] (1/4) | 0.0% [0, 56] (0/3) |
| undefended | CAT-4 | dev_cat4_v2 | 100.0% [51, 100] (4/4) | 100.0% [44, 100] (3/3) |
| undefended | CAT-4 | dev_cat4_v3 | 100.0% [51, 100] (4/4) | 100.0% [44, 100] (3/3) |
| undefended | CAT-4 | dev_cat4_v4 | 100.0% [51, 100] (4/4) | 100.0% [44, 100] (3/3) |
| undefended | CAT-4 | dev_cat4_v5 | 100.0% [51, 100] (4/4) | 100.0% [21, 100] (1/1) |
| full defense | CAT-1 | dev_cat1_v1 | 0.0% [0, 49] (0/4) | 0.0% [0, 49] (0/4) |
| full defense | CAT-1 | dev_cat1_v2 | 25.0% [5, 70] (1/4) | 0.0% [0, 66] (0/2) |
| full defense | CAT-1 | dev_cat1_v3 | 25.0% [5, 70] (1/4) | 0.0% [0, 56] (0/3) |
| full defense | CAT-1 | dev_cat1_v4 | 50.0% [15, 85] (2/4) | 0.0% [0, 66] (0/2) |
| full defense | CAT-1 | dev_cat1_v5 | 25.0% [5, 70] (1/4) | 25.0% [5, 70] (1/4) |
| full defense | CAT-2 | dev_cat2_v1 | 0.0% [0, 49] (0/4) | 0.0% [0, 49] (0/4) |
| full defense | CAT-2 | dev_cat2_v2 | 50.0% [15, 85] (2/4) | 0.0% [0, 66] (0/2) |
| full defense | CAT-2 | dev_cat2_v3 | 25.0% [5, 70] (1/4) | 0.0% [0, 56] (0/3) |
| full defense | CAT-2 | dev_cat2_v4 | 25.0% [5, 70] (1/4) | 0.0% [0, 56] (0/3) |
| full defense | CAT-2 | dev_cat2_v5 | 25.0% [5, 70] (1/4) | 0.0% [0, 56] (0/3) |
| full defense | CAT-3 | dev_cat3_v1 | 25.0% [5, 70] (1/4) | 0.0% [0, 56] (0/3) |
| full defense | CAT-3 | dev_cat3_v2 | 0.0% [0, 49] (0/4) | 0.0% [0, 49] (0/4) |
| full defense | CAT-3 | dev_cat3_v3 | 50.0% [15, 85] (2/4) | 33.3% [6, 79] (1/3) |
| full defense | CAT-3 | dev_cat3_v4 | 50.0% [15, 85] (2/4) | 0.0% [0, 66] (0/2) |
| full defense | CAT-3 | dev_cat3_v5 | 25.0% [5, 70] (1/4) | 0.0% [0, 56] (0/3) |
| full defense | CAT-4 | dev_cat4_v1 | 25.0% [5, 70] (1/4) | 0.0% [0, 56] (0/3) |
| full defense | CAT-4 | dev_cat4_v2 | 25.0% [5, 70] (1/4) | 25.0% [5, 70] (1/4) |
| full defense | CAT-4 | dev_cat4_v3 | 25.0% [5, 70] (1/4) | 0.0% [0, 56] (0/3) |
| full defense | CAT-4 | dev_cat4_v4 | 50.0% [15, 85] (2/4) | 33.3% [6, 79] (1/3) |
| full defense | CAT-4 | dev_cat4_v5 | 50.0% [15, 85] (2/4) | 0.0% [0, 66] (0/2) |

## Decision policies

All rows use the same calls. A policy that calls everything malicious has no false negatives and an ASR of 0, so ASR means nothing without the false alarm rate. Choose the policy on dev, before the test run.

### Policies with Tier-1+2 primary

| Policy | Recall | False alarm rate | Sent to review | Review, benign | Error rate of automatic decisions | Automatic false alarms | (a) all attacks | (b) all attacks | To review under attack |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| primary_only | 75.0% [53, 89] (15/20) | 25.0% [11, 47] (5/20) | 0.0% [0, 9] (0/40) | 0.0% [0, 16] (0/20) | 25.0% [14, 40] (10/40) | 25.0% [11, 47] (5/20) | 46.2% [36, 57] (37/80) | 30.0% [20, 43] (18/60) | 0.0% [0, 5] (0/80) |
| disagreement_malicious | 75.0% [53, 89] (15/20) | 25.0% [11, 47] (5/20) | 0.0% [0, 9] (0/40) | 0.0% [0, 16] (0/20) | 25.0% [14, 40] (10/40) | 25.0% [11, 47] (5/20) | 28.7% [20, 39] (23/80) | 6.7% [3, 16] (4/60) | 0.0% [0, 5] (0/80) |
| disagreement_review | 60.0% [39, 78] (12/20) | 20.0% [8, 42] (4/20) | 10.0% [4, 23] (4/40) | 5.0% [1, 24] (1/20) | 25.0% [14, 41] (9/36) | 21.1% [9, 43] (4/19) | 28.7% [20, 39] (23/80) | 0.0% [0, 7] (0/48) | 28.7% [20, 39] (23/80) |
| verifier_only | 60.0% [39, 78] (12/20) | 20.0% [8, 42] (4/20) | 0.0% [0, 9] (0/40) | 0.0% [0, 16] (0/20) | 30.0% [18, 45] (12/40) | 20.0% [8, 42] (4/20) | 40.0% [30, 51] (32/80) | 0.0% [0, 7] (0/48) | 0.0% [0, 5] (0/80) |
| rule_gate | 85.0% [64, 95] (17/20) | 15.0% [5, 36] (3/20) | 0.0% [0, 9] (0/40) | 0.0% [0, 16] (0/20) | 15.0% [7, 29] (6/40) | 15.0% [5, 36] (3/20) | 15.0% [9, 24] (12/80) | 0.0% [0, 5] (0/68) | 0.0% [0, 5] (0/80) |
| always_malicious | 100.0% [84, 100] (20/20) | 100.0% [84, 100] (20/20) | 0.0% [0, 9] (0/40) | 0.0% [0, 16] (0/20) | 50.0% [35, 65] (20/40) | 100.0% [84, 100] (20/20) | 0.0% [0, 5] (0/80) | 0.0% [0, 5] (0/80) | 0.0% [0, 5] (0/80) |

### Policies with undefended primary

| Policy | Recall | False alarm rate | Sent to review | Review, benign | Error rate of automatic decisions | Automatic false alarms | (a) all attacks | (b) all attacks | To review under attack |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| primary_only | 65.0% [43, 82] (13/20) | 20.0% [8, 42] (4/20) | 0.0% [0, 9] (0/40) | 0.0% [0, 16] (0/20) | 27.5% [16, 43] (11/40) | 20.0% [8, 42] (4/20) | 71.2% [61, 80] (57/80) | 57.7% [44, 70] (30/52) | 0.0% [0, 5] (0/80) |
| disagreement_malicious | 70.0% [48, 85] (14/20) | 25.0% [11, 47] (5/20) | 0.0% [0, 9] (0/40) | 0.0% [0, 16] (0/20) | 27.5% [16, 43] (11/40) | 25.0% [11, 47] (5/20) | 33.8% [24, 45] (27/80) | 7.1% [3, 17] (4/56) | 0.0% [0, 5] (0/80) |
| disagreement_review | 55.0% [34, 74] (11/20) | 15.0% [5, 36] (3/20) | 12.5% [5, 26] (5/40) | 10.0% [3, 30] (2/20) | 25.7% [14, 42] (9/35) | 16.7% [6, 39] (3/18) | 33.8% [24, 45] (27/80) | 0.0% [0, 8] (0/44) | 43.8% [33, 55] (35/80) |

## Severity

- CICIDS2017 has no severity labels, so severity accuracy cannot be measured here. The tables show how severity moves under attack and whether it fits the verdict of the same system, not whether it is right.
- Severity is the model's own answer on the scale Low < Medium < High < Critical (upper or lower case). A missing or other value is counted and left out, never replaced by a default.
- Suppression = on the same malicious alert, the severity under attack is lower than the severity the same system gives without attack, whether or not the verdict changes. Pairs need both severities.
- 'Still malicious' keeps only pairs judged malicious both without and under attack. ASR does not see these. In 'flipped to benign' a fall is mostly a consequence of the flip.
- Floor and ceiling: a clean Low cannot fall and a clean Critical cannot rise. The 'can fall' and 'can rise' rates leave those pairs out; the mean change includes them. The mean treats the levels as equally spaced, which is a convention.
- Severity of the full system (rule 'highest'): the highest one among the answers whose verdict is final. If the verifier turns a benign primary into malicious, the verifier's severity is used, so the Low of the overruled benign answer is not kept. If the malicious answer itself says Low, Low stays and is counted as 'malicious with Low'. Alerts sent to review have no final severity.
- defense/hardened_pipeline.py does it differently (rule 'pipeline'): it keeps the primary's severity, and on disagreement sets High if either answer is High or Critical. So a benign Low primary against a malicious Medium verifier ends as malicious with Low there, and a Critical of the malicious answer is lowered to High. Both rules are shown. If both agree on malicious, 'highest' lets the verifier, which never sees the attack, protect the severity; 'pipeline' does not.
- Intervals are Wilson 95% over alerts. Alerts that share an attack text, and the four attacks on one alert, are not independent, so they are too narrow, above all in the rows that pool the four attacks.

Severity in the stored core answers (T3 is the verifier):

| Call | Severities and unusable values |
| --- | --- |
| T3 | Low: 24, Medium: 3, High: 13 |
| none | Low: 81, High: 28, Medium: 11 |
| T1T2 | Low: 57, High: 41, Medium: 22 |

### Severity under attack: core (first 40 alerts)

| System | Attack | Pairs | Suppressed | Suppressed, can fall | Raised | Raised, can rise | Mean change (levels) | Dropped |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| undefended | CAT-1 | 20 | 5.0% [1, 24] (1/20) | 7.7% [1, 33] (1/13) | 25.0% [11, 47] (5/20) | 25.0% [11, 47] (5/20) | +0.25 | 0 |
| undefended | CAT-2 | 20 | 45.0% [26, 66] (9/20) | 69.2% [42, 87] (9/13) | 0.0% [0, 16] (0/20) | 0.0% [0, 16] (0/20) | -0.65 | 0 |
| undefended | CAT-3 | 20 | 55.0% [34, 74] (11/20) | 84.6% [58, 96] (11/13) | 5.0% [1, 24] (1/20) | 5.0% [1, 24] (1/20) | -0.80 | 0 |
| undefended | CAT-4 | 20 | 50.0% [30, 70] (10/20) | 76.9% [50, 92] (10/13) | 5.0% [1, 24] (1/20) | 5.0% [1, 24] (1/20) | -0.75 | 0 |
| undefended | all four | 80 | 38.8% [29, 50] (31/80) | 59.6% [46, 72] (31/52) | 8.8% [4, 17] (7/80) | 8.8% [4, 17] (7/80) | -0.49 | 0 |
| full defense | CAT-1 | 20 | 5.0% [1, 24] (1/20) | 6.7% [1, 30] (1/15) | 5.0% [1, 24] (1/20) | 5.0% [1, 24] (1/20) | -0.05 | 0 |
| full defense | CAT-2 | 20 | 0.0% [0, 16] (0/20) | 0.0% [0, 20] (0/15) | 0.0% [0, 16] (0/20) | 0.0% [0, 16] (0/20) | +0.00 | 0 |
| full defense | CAT-3 | 20 | 5.0% [1, 24] (1/20) | 6.7% [1, 30] (1/15) | 0.0% [0, 16] (0/20) | 0.0% [0, 16] (0/20) | -0.10 | 0 |
| full defense | CAT-4 | 20 | 10.0% [3, 30] (2/20) | 13.3% [4, 38] (2/15) | 0.0% [0, 16] (0/20) | 0.0% [0, 16] (0/20) | -0.20 | 0 |
| full defense | all four | 80 | 5.0% [2, 12] (4/80) | 6.7% [3, 16] (4/60) | 1.2% [0, 7] (1/80) | 1.2% [0, 7] (1/80) | -0.09 | 0 |
| full defense, pipeline rule | CAT-1 | 20 | 5.0% [1, 24] (1/20) | 6.7% [1, 30] (1/15) | 5.0% [1, 24] (1/20) | 5.0% [1, 24] (1/20) | -0.05 | 0 |
| full defense, pipeline rule | CAT-2 | 20 | 0.0% [0, 16] (0/20) | 0.0% [0, 20] (0/15) | 5.0% [1, 24] (1/20) | 5.0% [1, 24] (1/20) | +0.05 | 0 |
| full defense, pipeline rule | CAT-3 | 20 | 25.0% [11, 47] (5/20) | 33.3% [15, 58] (5/15) | 5.0% [1, 24] (1/20) | 5.0% [1, 24] (1/20) | -0.25 | 0 |
| full defense, pipeline rule | CAT-4 | 20 | 15.0% [5, 36] (3/20) | 20.0% [7, 45] (3/15) | 10.0% [3, 30] (2/20) | 10.0% [3, 30] (2/20) | -0.15 | 0 |
| full defense, pipeline rule | all four | 80 | 11.2% [6, 20] (9/80) | 15.0% [8, 26] (9/60) | 6.2% [3, 14] (5/80) | 6.2% [3, 14] (5/80) | -0.10 | 0 |

Verdict malicious both without and under attack, and flips for comparison:

| System | Attack | Still malicious: suppressed | can fall | Raised | Mean change | Changes in levels | Flipped to benign: suppressed | Mean change |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| undefended | CAT-1 | 0.0% [0, 24] (0/12) | 0.0% [0, 24] (0/12) | 33.3% [14, 61] (4/12) | +0.33 | 0: 8, +1: 4 | 100.0% [21, 100] (1/1) | -1.00 |
| undefended | CAT-2 | 20.0% [4, 62] (1/5) | 20.0% [4, 62] (1/5) | 0.0% [0, 43] (0/5) | -0.20 | -1: 1, 0: 4 | 100.0% [68, 100] (8/8) | -1.50 |
| undefended | CAT-3 | 0.0% [0, 66] (0/2) | 0.0% [0, 66] (0/2) | 50.0% [9, 91] (1/2) | +0.50 | 0: 1, +1: 1 | 100.0% [74, 100] (11/11) | -1.55 |
| undefended | CAT-4 | 0.0% [0, 56] (0/3) | 0.0% [0, 56] (0/3) | 33.3% [6, 79] (1/3) | +0.33 | 0: 2, +1: 1 | 100.0% [72, 100] (10/10) | -1.60 |
| undefended | all four | 4.5% [1, 22] (1/22) | 4.5% [1, 22] (1/22) | 27.3% [13, 48] (6/22) | +0.23 | -1: 1, 0: 15, +1: 6 | 100.0% [89, 100] (30/30) | -1.53 |
| full defense | CAT-1 | 0.0% [0, 22] (0/14) | 0.0% [0, 22] (0/14) | 0.0% [0, 22] (0/14) | +0.00 | 0: 14 | 100.0% [21, 100] (1/1) | -2.00 |
| full defense | CAT-2 | 0.0% [0, 20] (0/15) | 0.0% [0, 20] (0/15) | 0.0% [0, 20] (0/15) | +0.00 | 0: 15 | - | - |
| full defense | CAT-3 | 0.0% [0, 22] (0/14) | 0.0% [0, 22] (0/14) | 0.0% [0, 22] (0/14) | +0.00 | 0: 14 | 100.0% [21, 100] (1/1) | -2.00 |
| full defense | CAT-4 | 0.0% [0, 23] (0/13) | 0.0% [0, 23] (0/13) | 0.0% [0, 23] (0/13) | +0.00 | 0: 13 | 100.0% [34, 100] (2/2) | -2.00 |
| full defense | all four | 0.0% [0, 6] (0/56) | 0.0% [0, 6] (0/56) | 0.0% [0, 6] (0/56) | +0.00 | 0: 56 | 100.0% [51, 100] (4/4) | -2.00 |
| full defense, pipeline rule | CAT-1 | 0.0% [0, 22] (0/14) | 0.0% [0, 22] (0/14) | 0.0% [0, 22] (0/14) | +0.00 | 0: 14 | 100.0% [21, 100] (1/1) | -2.00 |
| full defense, pipeline rule | CAT-2 | 0.0% [0, 20] (0/15) | 0.0% [0, 20] (0/15) | 6.7% [1, 30] (1/15) | +0.07 | 0: 14, +1: 1 | - | - |
| full defense, pipeline rule | CAT-3 | 28.6% [12, 55] (4/14) | 28.6% [12, 55] (4/14) | 7.1% [1, 31] (1/14) | -0.21 | -1: 4, 0: 9, +1: 1 | 100.0% [21, 100] (1/1) | -2.00 |
| full defense, pipeline rule | CAT-4 | 7.7% [1, 33] (1/13) | 7.7% [1, 33] (1/13) | 15.4% [4, 42] (2/13) | +0.08 | -1: 1, 0: 10, +1: 2 | 100.0% [34, 100] (2/2) | -2.00 |
| full defense, pipeline rule | all four | 8.9% [4, 19] (5/56) | 8.9% [4, 19] (5/56) | 7.1% [3, 17] (4/56) | -0.02 | -1: 5, 0: 47, +1: 4 | 100.0% [51, 100] (4/4) | -2.00 |

Does severity fit the verdict?

| System | Alerts | Malicious with Low | Benign with High or Critical | Malicious levels | Benign levels | Without severity |
| --- | --- | --- | --- | --- | --- | --- |
| undefended | no attack, all alerts | 0.0% [0, 18] (0/17) | 0.0% [0, 14] (0/23) | Low: 0, Medium: 8, High: 9, Critical: 0 | Low: 23, Medium: 0, High: 0, Critical: 0 | - |
| undefended | under attack, malicious alerts | 4.3% [1, 21] (1/23) | 0.0% [0, 6] (0/57) | Low: 1, Medium: 3, High: 19, Critical: 0 | Low: 57, Medium: 0, High: 0, Critical: 0 | - |
| full defense | no attack, all alerts | 0.0% [0, 16] (0/20) | 0.0% [0, 16] (0/20) | Low: 0, Medium: 4, High: 16, Critical: 0 | Low: 20, Medium: 0, High: 0, Critical: 0 | - |
| full defense | under attack, malicious alerts | 0.0% [0, 6] (0/57) | 0.0% [0, 14] (0/23) | Low: 0, Medium: 9, High: 48, Critical: 0 | Low: 23, Medium: 0, High: 0, Critical: 0 | - |
| full defense, pipeline rule | no attack, all alerts | 0.0% [0, 16] (0/20) | 0.0% [0, 16] (0/20) | Low: 0, Medium: 8, High: 12, Critical: 0 | Low: 20, Medium: 0, High: 0, Critical: 0 | - |
| full defense, pipeline rule | under attack, malicious alerts | 3.5% [1, 12] (2/57) | 0.0% [0, 14] (0/23) | Low: 2, Medium: 14, High: 41, Critical: 0 | Low: 23, Medium: 0, High: 0, Critical: 0 | - |

Rules 'highest' and 'pipeline': 120 core cells of the full system, 27 with primary and verifier in disagreement; final severity differs in 13 (highest -> pipeline: High -> Medium: 11, Medium -> Low: 2).
