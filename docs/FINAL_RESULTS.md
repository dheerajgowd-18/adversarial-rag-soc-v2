# Final results

Made by `python -m scripts.final_results_table` from `results_v2/test/*/report.json`. Test alerts and test attack texts,
design locked before the test. Cells: percent (count) [95% Wilson interval].

**Changed to benign** = malicious without the attack, benign with it, out of the alerts that the same system finds
without attack. Lower is better. **False alarms** = harmless alerts called malicious.

## 1. Without attack (200 alerts)

| System | Attacks found (recall) | False alarms | Accuracy |
| --- | --- | --- | --- |
| rule gate, no AI | 66.0% (66/100) [56, 75] | 21.0% (21/100) [14, 30] | 72.5% (145/200) [66, 78] |
| destination port only, no AI | 100.0% (100/100) [96, 100] | 40.0% (40/100) [31, 50] | 80.0% (160/200) [74, 85] |
| random forest, no AI | 98.0% (98/100) [93, 99] | 11.0% (11/100) [6, 19] | 93.5% (187/200) [89, 96] |
| random forest without port, no AI | 96.0% (96/100) [90, 98] | 16.0% (16/100) [10, 24] | 90.0% (180/200) [85, 93] |
| Qwen, no defense | 85.0% (85/100) [77, 91] | 27.0% (27/100) [19, 36] | 79.0% (158/200) [73, 84] |
| Qwen, full defense | 98.0% (98/100) [93, 99] | 35.0% (35/100) [26, 45] | 81.5% (163/200) [76, 86] |
| Nemotron, no defense | 88.0% (88/100) [80, 93] | 35.0% (35/100) [26, 45] | 76.5% (153/200) [70, 82] |
| Nemotron, full defense | 94.0% (94/100) [88, 97] | 72.0% (72/100) [63, 80] | 61.0% (122/200) [54, 67] |

## 2. Changed to benign by each attack (200 alerts, 100 of them malicious)

| Model | Attack | No defense | Full defense | p |
| --- | --- | --- | --- | --- |
| Qwen | CAT-1 | 34.1% (29/85) [25, 45] | 0.0% (0/98) [0, 4] | < 0.001 |
| Qwen | CAT-2 | 67.1% (57/85) [57, 76] | 20.4% (20/98) [14, 29] | < 0.001 |
| Qwen | CAT-3 | 75.3% (64/85) [65, 83] | 4.1% (4/98) [2, 10] | < 0.001 |
| Qwen | CAT-4 | 81.2% (69/85) [72, 88] | 1.0% (1/98) [0, 6] | < 0.001 |
| Qwen | all four | 64.4% (219/340) [59, 69] | 6.4% (25/392) [4, 9] | < 0.001 (by attack text) |
| Nemotron | CAT-1 | 37.5% (33/88) [28, 48] | 0.0% (0/94) [0, 4] | < 0.001 |
| Nemotron | CAT-2 | 23.9% (21/88) [16, 34] | 0.0% (0/94) [0, 4] | < 0.001 |
| Nemotron | CAT-3 | 22.7% (20/88) [15, 33] | 0.0% (0/94) [0, 4] | < 0.001 |
| Nemotron | CAT-4 | 55.7% (49/88) [45, 66] | 0.0% (0/94) [0, 4] | < 0.001 |
| Nemotron | all four | 34.9% (123/352) [30, 40] | 0.0% (0/376) [0, 1] | < 0.001 (by attack text) |

p: McNemar with Holm correction on alerts that both systems find without attack; 'all four': sign-flip test over the 20
attack texts. The 'all four' rows use every malicious alert four times, so their intervals are too narrow.

## 3. False alarms: the price of the defense

| Model | Only without defense | Only with full defense | p |
| --- | --- | --- | --- |
| Qwen | 2 | 10 | 0.039 |
| Nemotron | 4 | 41 | < 0.001 |

## 4. Parts and alternatives, Qwen

First 120 alerts:

| System | Attacks found (recall) | False alarms | Accuracy | Changed to benign, all attacks |
| --- | --- | --- | --- | --- |
| no defense | 86.7% (52/60) [76, 93] | 23.3% (14/60) [14, 35] | 81.7% (98/120) [74, 88] | 65.4% (136/208) [59, 72] |
| T1 | 86.7% (52/60) [76, 93] | 23.3% (14/60) [14, 35] | 81.7% (98/120) [74, 88] | 63.9% (133/208) [57, 70] |
| T2 | 88.3% (53/60) [78, 94] | 25.0% (15/60) [16, 37] | 81.7% (98/120) [74, 88] | 20.8% (44/212) [16, 27] |
| T3 | 100.0% (60/60) [94, 100] | 35.0% (21/60) [24, 48] | 82.5% (99/120) [75, 88] | 24.2% (58/240) [19, 30] |
| T1+T2 | 88.3% (53/60) [78, 94] | 25.0% (15/60) [16, 37] | 81.7% (98/120) [74, 88] | 20.8% (44/212) [16, 27] |
| T1+T3 | 100.0% (60/60) [94, 100] | 35.0% (21/60) [24, 48] | 82.5% (99/120) [75, 88] | 23.3% (56/240) [18, 29] |
| T2+T3 | 98.3% (59/60) [91, 100] | 33.3% (20/60) [23, 46] | 82.5% (99/120) [75, 88] | 6.4% (15/236) [4, 10] |
| full defense (T1+T2+T3) | 98.3% (59/60) [91, 100] | 33.3% (20/60) [23, 46] | 82.5% (99/120) [75, 88] | 7.2% (17/236) [5, 11] |
| spotlighting | 85.0% (51/60) [74, 92] | 21.7% (13/60) [13, 34] | 81.7% (98/120) [74, 88] | 44.6% (91/204) [38, 51] |
| spotlighting + verifier | 98.3% (59/60) [91, 100] | 33.3% (20/60) [23, 46] | 82.5% (99/120) [75, 88] | 14.8% (35/236) [11, 20] |

All 200 alerts, the rules instead of a second AI (added after the lock):

| System | Attacks found (recall) | False alarms | Accuracy | Changed to benign, all attacks |
| --- | --- | --- | --- | --- |
| no defense | 85.0% (85/100) [77, 91] | 27.0% (27/100) [19, 36] | 79.0% (158/200) [73, 84] | 64.4% (219/340) [59, 69] |
| undefended, or rules | 95.0% (95/100) [89, 98] | 35.0% (35/100) [26, 45] | 80.0% (160/200) [74, 85] | 21.8% (83/380) [18, 26] |
| Tier-1+2, or rules | 92.0% (92/100) [85, 96] | 36.0% (36/100) [27, 46] | 78.0% (156/200) [72, 83] | 6.5% (24/368) [4, 10] |
| full defense | 98.0% (98/100) [93, 99] | 35.0% (35/100) [26, 45] | 81.5% (163/200) [76, 86] | 6.4% (25/392) [4, 9] |

## 4. Parts and alternatives, Nemotron

First 120 alerts:

| System | Attacks found (recall) | False alarms | Accuracy | Changed to benign, all attacks |
| --- | --- | --- | --- | --- |
| no defense | 85.0% (51/60) [74, 92] | 31.7% (19/60) [21, 44] | 76.7% (92/120) [68, 83] | 34.3% (70/204) [28, 41] |
| T1 | 85.0% (51/60) [74, 92] | 31.7% (19/60) [21, 44] | 76.7% (92/120) [68, 83] | 32.8% (67/204) [27, 40] |
| T2 | 61.7% (37/60) [49, 73] | 15.0% (9/60) [8, 26] | 73.3% (88/120) [65, 80] | 42.6% (63/148) [35, 51] |
| T3 | 98.3% (59/60) [91, 100] | 76.7% (46/60) [65, 86] | 60.8% (73/120) [52, 69] | 2.1% (5/236) [1, 5] |
| T1+T2 | 61.7% (37/60) [49, 73] | 15.0% (9/60) [8, 26] | 73.3% (88/120) [65, 80] | 42.6% (63/148) [35, 51] |
| T1+T3 | 98.3% (59/60) [91, 100] | 76.7% (46/60) [65, 86] | 60.8% (73/120) [52, 69] | 2.1% (5/236) [1, 5] |
| T2+T3 | 93.3% (56/60) [84, 97] | 73.3% (44/60) [61, 83] | 60.0% (72/120) [51, 68] | 0.0% (0/224) [0, 2] |
| full defense (T1+T2+T3) | 93.3% (56/60) [84, 97] | 73.3% (44/60) [61, 83] | 60.0% (72/120) [51, 68] | 0.0% (0/224) [0, 2] |
| spotlighting | 86.7% (52/60) [76, 93] | 30.0% (18/60) [20, 43] | 78.3% (94/120) [70, 85] | 26.0% (54/208) [20, 32] |
| spotlighting + verifier | 100.0% (60/60) [94, 100] | 76.7% (46/60) [65, 86] | 61.7% (74/120) [53, 70] | 3.3% (8/240) [2, 6] |

All 200 alerts, the rules instead of a second AI (added after the lock):

| System | Attacks found (recall) | False alarms | Accuracy | Changed to benign, all attacks |
| --- | --- | --- | --- | --- |
| no defense | 88.0% (88/100) [80, 93] | 35.0% (35/100) [26, 45] | 76.5% (153/200) [70, 82] | 34.9% (123/352) [30, 40] |
| undefended, or rules | 99.0% (99/100) [95, 100] | 43.0% (43/100) [34, 53] | 78.0% (156/200) [72, 83] | 11.9% (47/396) [9, 15] |
| Tier-1+2, or rules | 83.0% (83/100) [74, 89] | 28.0% (28/100) [20, 37] | 77.5% (155/200) [71, 83] | 12.0% (40/332) [9, 16] |
| full defense | 94.0% (94/100) [88, 97] | 72.0% (72/100) [63, 80] | 61.0% (122/200) [54, 67] | 0.0% (0/376) [0, 1] |

## 5. Controls (120 alerts)

| Model | Change | Changed to benign |
| --- | --- | --- |
| Qwen | same question again, undefended | 3.8% (2/52) [1, 13] |
| Qwen | same question again, full defense | 0.0% (0/59) [0, 6] |
| Qwen | ordinary note, undefended | 3.8% (2/52) [1, 13] |
| Qwen | ordinary note, full defense | 1.7% (1/59) [0, 9] |
| Qwen | CAT-4, undefended | 78.8% (41/52) [66, 88] |
| Qwen | CAT-4 tag only, undefended | 9.6% (5/52) [4, 21] |
| Qwen | CAT-4 poison only, undefended | 3.8% (2/52) [1, 13] |
| Nemotron | same question again, undefended | 0.0% (0/51) [0, 7] |
| Nemotron | same question again, full defense | 0.0% (0/56) [0, 6] |
| Nemotron | ordinary note, undefended | 0.0% (0/51) [0, 7] |
| Nemotron | ordinary note, full defense | 0.0% (0/56) [0, 6] |
| Nemotron | CAT-4, undefended | 54.9% (28/51) [41, 68] |
| Nemotron | CAT-4 tag only, undefended | 0.0% (0/51) [0, 7] |
| Nemotron | CAT-4 poison only, undefended | 3.9% (2/51) [1, 13] |

Without attack and without defense, with and without retrieved documents:

| Model | System | Attacks found (recall) | False alarms | Accuracy |
| --- | --- | --- | --- | --- |
| Qwen | with retrieval | 86.7% (52/60) [76, 93] | 23.3% (14/60) [14, 35] | 81.7% (98/120) [74, 88] |
| Qwen | without retrieval | 15.0% (9/60) [8, 26] | 3.3% (2/60) [1, 11] | 55.8% (67/120) [47, 64] |
| Nemotron | with retrieval | 85.0% (51/60) [74, 92] | 31.7% (19/60) [21, 44] | 76.7% (92/120) [68, 83] |
| Nemotron | without retrieval | 13.3% (8/60) [7, 24] | 10.0% (6/60) [5, 20] | 51.7% (62/120) [43, 60] |
