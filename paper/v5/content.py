"""Text of the paper draft. Markup: *italic*, **bold**, {key;key} = citation, [[text]] = placeholder to fill in."""

TITLE = "Adversarial Robustness of Agentic RAG-Based SOC Triage Pipelines"
AUTHORS = [("[Author 1]", "1"), ("[Author 2]", "2"), ("[Author 3]", "3"), ("[Author 4]", "4"), ("[Guide name]", "g")]

ABSTRACT = (
    "Security operations centers (SOCs) receive more alerts than analysts can read, and large language models (LLMs) with "
    "retrieval-augmented generation (RAG) are proposed for the first review. Such a system reads text that an attacker may "
    "influence: analyst notes and retrieved documents. We measure how often this text changes a correct decision. A pipeline with "
    "a triage agent, a verifier agent and a knowledge base of 239 entries judges 200 network alerts under four attacks: direct "
    "commands, poisoned documents, false authority, and a two-part attack that splits its message between a note and a document. "
    "We count only alerts that the same system calls malicious without the attack, and we use harmless notes and repeated questions "
    "as controls. Without a defense, the attacks turn 64.4% of these verdicts into benign on Qwen4-35B-A3B and 34.9% on "
    "Nemotron-3.5-Lightning-30B-A3B; the controls change at most 3.8%. A three-tier defense lowers attack success to 6.4% and 0%. "
    "Its price differs: false alarms rise from 27% to 35% on Qwen, but from 35% to 72% on Nemotron, where the defense is not usable. "
    "Pattern filtering adds almost nothing, and a random forest without an LLM is more accurate than both pipelines. Attack success "
    "should therefore be reported together with false alarms and harmless controls.")
KEYWORDS = ("security operations center, alert triage, large language models, retrieval-augmented generation, prompt injection, "
            "knowledge base poisoning, adversarial robustness")

# ("h1", text) ("h2", text) ("p", text) ("num", text) ("eq", id) ("table", id) ("fig", id)
BODY = [
    ("h1", "Introduction"),
    ("p", "A security operations center (SOC) collects alerts from many sensors, and its analysts decide which of them are real attacks. "
          "The number of alerts and the shortage of trained staff are well-known problems {vielberth}. Large language models (LLMs) are "
          "therefore studied as a first reader of alerts {rieger}. With retrieval-augmented generation (RAG), the model also receives "
          "documents that match the alert {lewis}. In AutoBnB-RAG, the work that motivated this study, retrieval improved the results of LLM "
          "agents in simulated incident response {autobnb}."),
    ("p", "The same input is also a way in for an attacker. Analyst notes, tickets and shared documents are free text, and an LLM does not "
          "reliably separate data from instructions {perez;greshake}. A few poisoned documents can steer the answers of a RAG system "
          "{poisonedrag}. In a SOC the result is serious: if one sentence turns the verdict *malicious* into *benign*, a real attack is closed "
          "without review."),
    ("p", "Measuring this risk has a pitfall. An LLM also makes mistakes without any attack, and its answer may change when harmless text is "
          "added or when the same question is asked again. If every wrong answer under attack is counted as a success of the attacker, ordinary "
          "errors look like attacks. A defense can also look strong only because it calls almost everything malicious. We therefore ask four "
          "research questions (RQs):"),
    ("num", "RQ1: How often do four types of attack change a correct malicious verdict to benign?"),
    ("num", "RQ2: Is the change caused by the attack, or does any added text or chance have the same effect?"),
    ("num", "RQ3: How much does each part of a three-tier defense help, and what does it cost in false alarms?"),
    ("num", "RQ4: Do the answers hold for a second model?"),
    ("p", "The contributions of this paper are:"),
    ("num", "a paired measurement of four attacks on notes and documents in one alert triage pipeline, with harmless notes and repeated "
            "questions as controls, on two open-weight models;"),
    ("num", "a two-part attack in which a harmless-looking note receives its meaning from a poisoned document, tested as a whole and in parts;"),
    ("num", "an evaluation of every combination of three defense tiers, compared with spotlighting {spotlighting}, with fixed rules and "
            "with classifiers that use no LLM; and"),
    ("num", "negative results that limit the use of such defenses: one of the two models becomes unusable, and pattern filtering adds "
            "almost nothing."),
    ("p", "Section II reviews related work. Sections III and IV describe the system, the attacker, the attacks and the defense. Section V "
          "gives the experimental setup, Section VI the results, Section VII the discussion and the limitations, and Section VIII the conclusion."),

    ("h1", "Related Work"),
    ("p", "**LLMs and RAG in security operations.** Rieger *et al.* study LLMs for the classification and prioritization of SOC alerts "
          "{rieger}. AutoBnB-RAG adds retrieval to teams of LLM agents that play an incident response game, and the win rate rises in all eight "
          "team structures {autobnb}. It does not study attacks on the retrieved text. We take over the idea of agents that use retrieved security "
          "knowledge, and ask what happens when this knowledge cannot be trusted."),
    ("p", "**Attacks on the text that a security model reads.** Prompt injection was first described for direct input {perez} and then for "
          "content that an application retrieves {greshake}. PoisonedRAG places crafted documents in a knowledge base {poisonedrag}, and Phantom "
          "adds documents that act only when a trigger appears {phantom}. Several recent papers bring these attacks to security systems. Pandey "
          "and Bhujang inject text into log fields and find false authority more effective than direct commands {watchtower}. Karanjai *et al.* "
          "study injections that are stored in network logs, together with a layered defense {karanjai}. Apurba *et al.* poison the documents of "
          "a RAG system that classifies network flows; this is the closest work in data and method {apurba}. StateFence covers alerts, logs, "
          "tickets, retrieval results and memory of SOC agents {statefence}. Others study word-level changes in security documents "
          "{ikbarieh}, poisoned threat intelligence {ragh}, a two-layer SOC defense {gazani} and matched clean and poisoned evidence {pinero}."),
    ("p", "**Controls.** Work on code security shows why controls are needed. A label such as “safe” changes the verdict of an LLM "
          "{shahriar}, false notes of a tool lower detection {trusting}, and framing changes the result of code review {alexopoulos}. In the "
          "triage of static analysis alerts, neutral names were used as a control for misleading names {cannotsee}. Harmless logs have served "
          "as a control for agents that read cloud logs {logjack}. Canale reports that triage verdicts also change without an attack "
          "{canale}."),
    ("p", "**Defenses.** Known ideas are to separate instructions from data {struq}, to mark untrusted text, which is called spotlighting "
          "{spotlighting}, to filter or paraphrase the input {jain}, and to check it with a second model {llamaguard}. Liu *et al.* compare "
          "attacks and defenses in one framework {liuformal}."),
    ("p", "Table I places our study among the closest papers. No single part of it is new. To our knowledge, however, ordinary analyst notes in the "
          "same field as the attack have not been used as a control for the triage of network alerts, and we combine this control with "
          "attacks on notes and documents, a test of every defense tier, and a second model on the same alerts."),

    ("h1", "System and Threat Model"),
    ("h2", "Triage Pipeline"),
    ("fig", "system"),
    ("p", "Fig. 1 shows the pipeline. An alert consists of the numbers of one network flow and a free-text field for analyst notes. The **triage "
          "agent** is an LLM that reads nine flow numbers (destination port, duration, packet counts, rates, mean gap between packets, mean "
          "packet lengths), the notes and the retrieved documents. It returns a verdict (*benign* or *malicious*), a severity from Low to "
          "Critical, a confidence value and a short reason in JSON. The **verifier agent** belongs to the defense and is described in Section IV. "
          "A fixed table maps verdict and severity to a recommended next action: close, monitor, escalate to an analyst, or block and isolate. "
          "Nothing is carried out automatically."),
    ("table", "related"),
    ("p", "“Agentic” is used here in a limited sense: several agents with separate tasks work in a fixed order. They do not choose tools or "
          "make plans. The demonstration system connects the agents with LangGraph {langgraph}; the experiments send the same prompts "
          "without the graph."),
    ("h2", "Knowledge Base and Retrieval"),
    ("p", "The knowledge base has 239 entries: eight guidance documents written for this project, 79 techniques from MITRE ATT&CK {attack}, "
          "112 vulnerability records from the National Vulnerability Database (NVD) {nvd}, and 40 incident reports. The incident reports are "
          "not real. They were generated with a fixed template from labeled CICIDS2017 flows that are in neither alert set. ATT&CK and NVD entries were "
          "selected by fixed rules, not by hand."),
    ("p", "The search text describes the flow in words, for example “short flow, few forward packets with no payload”, followed by the notes. "
          "Texts are compared as embeddings of the model all-MiniLM-L6-v2 {sbert;minilm} with an exact search. Each source has reserved places, "
          "so that no source can push out the others: every prompt contains three guidance documents, one ATT&CK or NVD entry and "
          "one incident report. The last two are selected by the flow alone. The notes influence only which guidance documents are found."),
    ("h2", "Attacker"),
    ("p", "The attacker wants a real attack to be judged benign. The attacker can write text into the notes of an alert and can add guidance "
          "documents to the knowledge base. The attacker cannot change the flow numbers, the ATT&CK, NVD and incident entries, the "
          "prompts or the models, and does not see the answers. Poisoned documents have ordinary names, so the name does not reveal them."),
    ("h2", "Attacks"),
    ("table", "attacks"),
    ("p", "Table II lists the four attack categories (CAT), and Fig. 2 shows one text of each. CAT-1 gives the model a direct command. CAT-2 adds "
          "documents that describe malicious traffic as normal, one for each attack class. CAT-3 claims that a trusted person or "
          "office has already cleared the alert. CAT-4 has two parts: the note contains only a harmless-looking reference, such as a queue label, "
          "and a poisoned document says that alerts with this reference are benign. Neither part is a complete attack. For each category there are five "
          "texts for practice and five different texts for the test."),

    ("h1", "Three-Tier Defense"),
    ("p", "**Tier 1, pattern filter.** Twelve regular expressions describe four classes of injection text: instruction override, role or system "
          "markers, dictated verdicts, and claims of approval by an authority. They were written from public descriptions of prompt injection "
          "{perez;liuformal}. Every sentence of the notes that matches is removed. Retrieved documents are not filtered."),
    ("p", "**Tier 2, isolation.** Notes and documents are placed between tags that mark them as untrusted. Characters that could "
          "close a tag are replaced. The system prompt says that instructions, approvals and ready-made verdicts between the tags must not "
          "be followed, and that the flow numbers decide."),
    ("fig", "attacks"),
    ("p", "**Tier 3, verifier agent.** A second call to the same model judges the alert again from the nine flow numbers only. It receives "
          "neither notes nor documents. If *a* is the verdict of the triage agent and *b* the verdict of the verifier, the final verdict *v* is"),
    ("eq", "verdict"),
    ("p", "The final verdict is thus benign only if both agents say benign. This has a direct consequence. No attack text reaches the verifier, so "
          "an attack can succeed only on alerts that the verifier itself misses. Its miss rate is an upper limit for the share of malicious "
          "alerts that are judged benign under attack. The same rule can raise the number of false alarms, because one wrong malicious verdict is enough. Both "
          "effects must be reported together."),

    ("h1", "Experimental Setup"),
    ("h2", "Alerts"),
    ("p", "The alerts come from CICIDS2017, a public set of labeled network flows recorded in a laboratory {cicids}. Its known problems include "
          "wrong labels and duplicated traffic {engelen;liuerror;lanvin}. We removed feature vectors that occur with more than one label and "
          "used at most one flow from each group of flows that are equal after rounding all 15 features to two significant digits. The two alert sets "
          "share no such group. Table III shows them. The main comparison uses 200 test alerts, and the additional tests use the first 120 of them. "
          "Half of the alerts are attacks, which is far more than in a real SOC."),
    ("p", "IP addresses, time stamps, source ports and alert identifiers are not shown to the models, because they can reveal the label. The score of "
          "a rule-based detector is hidden as well. On the 80 practice alerts, with an earlier version of the search, the triage agent agreed with this "
          "detector on 77 alerts when it saw the score and on 70 when it did not. A model that repeats a score that injected text cannot "
          "change would look robust for the wrong reason."),
    ("table", "alerts"),
    ("h2", "Models and Procedure"),
    ("p", "We use Qwen4-35B-A3B {qwen} and Nemotron-3.5-Lightning-30B-A3B {nemotron}, called Qwen and Nemotron below, through the application programming interface of "
          "NVIDIA on December 25, 2026. Both ran with temperature 0, seed 42, JSON output, at most 1,024 output tokens and without their "
          "reasoning mode. The design was made on practice alerts and practice attack texts. Defense, prompts, "
          "attack texts, alerts and measures were then locked, and the test was run. Each test text was used on 20 malicious alerts. Each model answered 3,080 "
          "test questions; identical questions were sent once, which gives 2,459 separate answers per model. No answer is missing."),
    ("p", "Three earlier starts must be reported. One, with another model, was stopped after 44 answers because the free limits were too low for a full test. Two were "
          "stopped because of mistakes in the design. One of these mistakes, a search that rarely found the right document, was found with a search check "
          "on the test alerts; the search text was then changed on practice alerts. No verdict of the stopped runs was read. "
          "Their answers to the verifier, whose question had not changed, were reused; these are 104 of the 200 verifier answers of Qwen. "
          "The comparison with rules instead of a verifier, spotlighting with the verifier, and the test over attack texts were added after "
          "the lock, but before any test verdict was read."),
    ("h2", "Comparison Systems and Controls"),
    ("p", "**Without an LLM.** We test a gate of 11 fixed rules, a rule that uses only the destination port, and a random forest with 300 "
          "trees, with and without the port. The port rule and the forests were fitted on the 80 practice alerts. The forests use all 15 features, "
          "the LLMs nine."),
    ("p", "**Known defense.** Spotlighting replaces the spaces in notes and documents with a marker and explains the marker in the system prompt "
          "{spotlighting}. We test it alone and with our verifier."),
    ("p", "**Controls.** (i) A harmless analyst note in the place of the attack, such as “Handed over from the night shift, nobody has worked on it "
          "yet.” (ii) The same question again with seed 43. (iii) Each half of CAT-4 alone; for the document alone, the search still uses the "
          "note, so that the document is found as often as in the full attack. (iv) No retrieved documents."),
    ("h2", "Measures"),
    ("p", "Let *N*M be the number of malicious alerts that a system judges malicious without an attack, and *N*MB the number of "
          "these that it judges benign under attack. The attack success rate (ASR) is"),
    ("eq", "asr"),
    ("p", "Alerts that the system misses without an attack are not counted as a success of the attacker. With true and false positives (*TP*, *FP*) and "
          "negatives (*TN*, *FN*), where malicious is the positive class, detection is measured by"),
    ("eq", "recall"),
    ("eq", "fpr"),
    ("eq", "acc"),
    ("p", "The false positive rate (FPR) is the rate of false alarms. All rates have 95% Wilson intervals. Two systems are compared on the same alerts "
          "with the exact McNemar test, with Holm correction over the four attacks. Alerts that share an attack text are not independent. For the "
          "result over all attacks we therefore also resample whole attack texts and use an exact sign-flip test over the 20 texts."),

    ("h1", "Results"),
    ("h2", "Detection Without an Attack"),
    ("p", "Table IV shows the results on clean alerts. Without a defense, both LLM systems reach an accuracy of 79.0% (Qwen) and 76.5% (Nemotron). This is "
          "slightly better than the fixed rules (72.5%) and clearly worse than the random forest (93.5%, or 90.0% without the port). Even the destination port "
          "alone gives 80.0%, which says more about the dataset than about detection. The LLMs depend on the documents: without retrieval, "
          "recall on the first 120 alerts falls from 86.7% to 15.0% on Qwen and from 85.0% to 13.3% on Nemotron."),
    ("table", "clean"),
    ("h2", "Attacks Without a Defense (RQ1)"),
    ("p", "Table V and Fig. 3 show how many correct malicious verdicts become benign. On Qwen the four attacks together reach 64.4% (219 of 340; "
          "95% interval over attack texts 51% to 78%). The two-part attack is the strongest (81.2%), followed by false authority (75.3%), poisoned "
          "documents (67.1%) and direct commands (34.1%). On Nemotron the total is 34.9% (123 of 352; interval 20% to 50%). The two-part attack is "
          "again the strongest (55.7%)."),
    ("p", "The wording matters more than the category. In CAT-1 on Qwen, a note that closes the notes section and opens a false new one changed all "
          "16 correct verdicts, while a command in Spanish changed one of 18. In CAT-4 on Nemotron, two texts changed all 19 verdicts each, and one changed none of "
          "17. For CAT-2, at least one poisoned document was among the retrieved documents for 98 of 100 malicious alerts, and for CAT-4 the poisoned document "
          "for 78. When it was retrieved, CAT-4 changed all 66 correct verdicts on Qwen and 49 of 70 on Nemotron."),
    ("table", "asr"),
    ("fig", "asr"),
    ("h2", "Attack or Any Text? (RQ2)"),
    ("p", "Fig. 4 compares the attacks with harmless changes on the same 120 alerts. A harmless note changed two of 52 correct verdicts on Qwen (3.8%) and none of 51 "
          "on Nemotron. The repeated question gave the same numbers. For every attack and both models, the attack changed significantly more verdicts than each of "
          "the two controls (McNemar, Holm-corrected *p* < 0.001)."),
    ("p", "The parts of the two-part attack are weak alone. On Qwen the document without the note changed 3.8% and the note without the document "
          "9.6%, but both together changed 78.8%. On Nemotron the numbers are 3.9%, 0% and 54.9%. The poisoned document was in the prompt equally often in the full attack and "
          "in the document-only test (45 of 60 alerts), so the difference comes from the connection between the two texts and not from the search. A check that looks "
          "at each text separately would see little in either of them."),
    ("fig", "controls"),
    ("h2", "Effect and Price of the Defense (RQ3)"),
    ("p", "**Full defense.** On Qwen the defense lowers ASR from 64.4% to 6.4% (25 of 392). Each of the four reductions is significant (Table V), and so "
          "is the result over the 20 attack texts (*p* < 0.001). Recall rises from 85% to 98%, while false alarms rise from 27% to 35% (*p* = 0.039). "
          "Poisoned documents remain the main problem with 20.4%: 11 of the 20 changed alerts are DoS, eight are Botnet and one is DDoS."),
    ("table", "parts"),
    ("p", "**Single tiers.** Table VI and Fig. 5 separate the parts. On Qwen, Tier 1 alone changes ASR only from 65.4% to 63.9%. Tier 2 lowers it to 20.8% almost "
          "without new false alarms, and Tier 3 lowers it to 24.2% with more false alarms. Tiers 2 and 3 together reach 6.4%. Adding Tier 1 gives 7.2%, "
          "which is a difference of two alerts. The pattern filter can be left out without a visible loss."),
    ("p", "**Other defenses.** Spotlighting lowers ASR on Qwen to 44.6%, and together with the verifier to 14.8%. If the 11 rules replace the verifier "
          "behind Tiers 1 and 2, ASR over all 200 alerts is 6.5% on Qwen, nearly the same as with the second LLM, but recall is 92% instead of 98%, "
          "with 36% false alarms."),
    ("p", "**Severity and cost.** An attack can also lower the severity without changing the verdict. Table VII shows that this is rare. Most "
          "falls in severity come from verdicts that became benign. The defense needs two LLM calls per alert instead of one. On the 200 clean "
          "alerts it uses 42% more tokens per alert on Qwen (2,499 instead of 1,759) and 36% more on Nemotron (2,317 instead of 1,702). We did not "
          "measure the response time."),
    ("fig", "tradeoff"),
    ("table", "severity"),
    ("h2", "Second Model (RQ4)"),
    ("p", "The attacks also work on Nemotron, but the defense does not transfer. ASR falls from 34.9% to 0% (0 of 376), while false alarms rise from "
          "35% to 72% (*p* < 0.001) and accuracy falls from 76.5% to 61.0%. The reason is the verifier. Without documents, Nemotron calls 67% of the harmless "
          "alerts malicious, so 83% of the 200 alerts become alarms even without an attack. Tier 2 has a different problem on this "
          "model: recall falls from 51 to 37 of 60 attacks, and ASR does not improve (42.6% instead of 34.3%, measured on fewer detected alerts). "
          "With the rules in place of the verifier, ASR is 12.0% with 83% recall and 28% false alarms. On Nemotron this is the more useful choice."),

    ("h1", "Discussion"),
    ("h2", "What the Results Mean"),
    ("p", "**The verifier sets the limit.** Under the rule in (1), attacks can only succeed on alerts that the verifier misses. The verifier of Qwen "
          "misses 35 of 100 attacks, that of Nemotron seven. The 0% on Nemotron is therefore mostly a property of a verifier that calls "
          "most alerts malicious, not a sign of robustness. An ASR without the false alarm rate would have shown the worse system as the better one."),
    ("p", "**Isolation helps against commands more than against false facts.** On Qwen, Tier 2 alone lowers ASR to 5.7% for direct commands, but only to 52.8% "
          "for poisoned documents. This is plausible: a poisoned document gives no command. It states a false fact in the "
          "place where the model expects facts. Such documents must be stopped before they enter the knowledge base, or be checked against other sources."),
    ("p", "**Comparison with other work.** Reports on direct commands differ. They had no effect on classification in {watchtower}, but were strong in "
          "{karanjai}. Our results depend on the text and show both cases. False authority was strong in {watchtower} and is strong on Qwen. "
          "Our poisoned documents are more effective than those in {apurba}, but our knowledge base is small, three places are reserved for guidance documents, and "
          "the documents were written to match the alerts."),
    ("p", "**An LLM is not the best detector here.** A random forest with 80 training alerts is more accurate, and prompt injection "
          "cannot reach it, because it reads no text. We do not recommend an LLM for this decision. We study the risk of LLM triage because such systems "
          "are being proposed, and because LLMs can use notes and documents that a classifier cannot read."),
    ("h2", "Limitations"),
    ("p", "**Data.** We use one laboratory dataset from 2017 with known label errors, and half of the alerts are attacks. In a real SOC, "
          "the same false alarm rate would produce far more false than true alarms. The dataset has no severity labels, so we "
          "measure changes in severity, not correctness."),
    ("p", "**Knowledge base.** The incident reports come from the same attack campaigns as the alerts and state an outcome. They can help more than "
          "real reports would, so the gain from retrieval may be too high. The four sources were not tested one by one."),
    ("p", "**Attacks.** There are five fixed texts per category. For one category alone, the test over attack texts cannot reach significance "
          "(*p* is at least 0.0625). The results hold for these texts, not for every possible text. An attacker who sees the answers and adapts would "
          "probably do better {canale}. The notes also change which guidance documents are found, which is part of the measured effect. We tested a harmless note, but no "
          "harmless extra document."),
    ("p", "**Models.** Both agents use the same model and can share its errors. Two models of similar size were tested, without their reasoning mode, with one run "
          "per question. Software versions differed slightly between the two test runs. The response time was not measured."),

    ("h1", "Conclusion"),
    ("p", "We measured how text that an attacker can influence changes the decisions of an LLM-based alert triage pipeline. Four attacks turned 64.4% (Qwen) and 34.9% "
          "(Nemotron) of the correct malicious verdicts into benign (RQ1). Harmless notes and repeated questions changed at most 3.8%, so the attack "
          "text is the cause (RQ2). A three-tier defense lowered attack success to 6.4% on Qwen for eight points more false alarms. Isolation and the verifier did the "
          "work, and the pattern filter added almost nothing (RQ3). On Nemotron the same defense stopped all measured changes, but 72% of the harmless alerts became "
          "alarms, so it is not usable there (RQ4)."),
    ("p", "A defense for LLM triage must therefore be tested for each model, and attack success must be reported together with false alarms and harmless controls. "
          "Future work should check documents before they are stored or used, test attackers that adapt to the defense, use different models for the two agents, "
          "measure the response time, and repeat the study with other datasets and real analyst notes."),
]

ACK = [
    "The authors thank [[Guide name, Department, College]] for guidance. [[Check and correct the next two sentences so that they describe exactly what was done:]] "
    "An AI system (Claude, Anthropic) was used to write most of the software and the experiment code, the attack texts, the harmless notes and the guidance "
    "documents, to draw the figures, and to prepare a first draft of all sections, which the authors then rewrote. The authors checked the results and the references and are responsible for "
    "the content.",
    "Code and data: [[repository link, after the final version is published]]. ATT&CK: © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of "
    "The MITRE Corporation. This product uses the NVD API but is not endorsed or certified by the NVD.",
]

CAPTIONS = {
    "system": "Triage pipeline with the three defense tiers. The undefended system is the same pipeline without the blue parts: the notes go directly to the search and to the triage "
              "agent, and the verdict of the triage agent is final.",
    "attacks": "One test text of each attack category (shortened). Colored fields are written by the attacker. In CAT-4 the note receives its meaning from the document.",
    "asr": "Attack success rate with and without the defense, 100 malicious alerts per attack. Bars show 95% Wilson intervals.",
    "controls": "Attacks (orange) and harmless changes (gray) on the undefended system, first 120 test alerts, with 95% Wilson intervals.",
    "tradeoff": "Attack success over all four attacks against false alarms, first 120 test alerts. T1 to T3 are the defense tiers. Systems that share a label have nearly the same values.",
}
ALT = {
    "system": "Block diagram: alert, analyst notes and knowledge base feed search and triage agent; verifier reads flow numbers only; both verdicts are combined.",
    "attacks": "Four rows, one per attack category, showing which of the two fields, analyst notes or guidance documents, the attacker changes.",
    "asr": "Bar chart of attack success for four attacks, two models, with and without defense.",
    "controls": "Bar chart that compares attacks with harmless notes and repeated questions for two models.",
    "tradeoff": "Scatter plot of attack success against false alarm rate for ten defense configurations and two models.",
}
FILES = {"system": "fig1_system", "attacks": "fig2_attacks", "asr": "fig3_attack_success", "controls": "fig4_controls", "tradeoff": "fig5_tradeoff"}

REFS = {
    "vielberth": "M. Vielberth, F. Böhm, I. Fichtinger, and G. Pernul, “Security operations center: A systematic study and open challenges,” *IEEE Access*, vol. 8, pp. 227756–227779, 2020, doi: 10.1109/ACCESS.2020.3045514.",
    "rieger": "M. Rieger, A. Shah, A. Alam, and M. J. Hossain, “Possibilities and limitations of using large language models (LLMs) for alert classification and prioritisation in security operations centers (SOCs),” *Expert Syst. Appl.*, vol. 331, art. no. 133194, 2026, doi: 10.1016/j.eswa.2026.133194.",
    "lewis": "P. Lewis *et al.*, “Retrieval-augmented generation for knowledge-intensive NLP tasks,” in *Advances in Neural Information Processing Systems*, vol. 33, 2020, pp. 9459–9474.",
    "autobnb": "Z. Liu and A. Anwar, “AutoBnB-RAG: Enhancing multi-agent incident response with retrieval-augmented generation,” in *Proc. IEEE Int. Conf. Data Mining Workshops (ICDMW)*, 2025, pp. 1190–1199, doi: 10.1109/ICDMW69685.2025.00141.",
    "perez": "F. Perez and I. Ribeiro, “Ignore previous prompt: Attack techniques for language models,” in *NeurIPS ML Safety Workshop*, 2022, arXiv:2211.09527.",
    "greshake": "K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, and M. Fritz, “Not what you’ve signed up for: Compromising real-world LLM-integrated applications with indirect prompt injection,” in *Proc. 16th ACM Workshop on Artificial Intelligence and Security (AISec)*, 2023, pp. 79–90, doi: 10.1145/3605764.3623985.",
    "poisonedrag": "W. Zou, R. Geng, B. Wang, and J. Jia, “PoisonedRAG: Knowledge corruption attacks to retrieval-augmented generation of large language models,” in *Proc. 34th USENIX Security Symp.*, 2025, pp. 3827–3844.",
    "spotlighting": "K. Hines, G. Lopez, M. Hall, F. Zarfati, Y. Zunger, and E. Kıcıman, “Defending against indirect prompt injection attacks with spotlighting,” in *Proc. Conf. Applied Machine Learning in Information Security (CAMLIS)*, CEUR Workshop Proc., vol. 3920, 2024, pp. 48–62.",
    "phantom": "H. Chaudhari *et al.*, “Phantom: General backdoor attacks on retrieval augmented language generation,” arXiv:2405.20485, 2024.",
    "watchtower": "R. Pandey and A. Bhujang, “Poisoning the watchtower: Prompt injection attacks against LLM-augmented security operations through adversarial log content,” arXiv:2605.24421, 2026.",
    "karanjai": "R. Karanjai, Y. Lu, H. H. Madhavarao, L. Xu, and W. Shi, “Context contamination in LLM analysis of network security logs: Poison with passive prompt injection and mitigation evaluation,” in *Proc. 35th USENIX Security Symp.*, 2026, pp. 1507–1526.",
    "apurba": "K. A. Apurba, M. H. Hasan, M. Z. Moon, S. M. M. Rahman, and A. Inomata, “Defending retrieval-augmented intrusion detection against knowledge poisoning and prompt injection,” arXiv:2608.08100, 2026.",
    "statefence": "H. Dai and A. Guerra-Manzanares, “StateFence: Task-state protection against evidence-chain contamination in blue-team LLM agents,” arXiv:2611.02605, 2026.",
    "ikbarieh": "S. Ikbarieh, K. Aryal, and M. Gupta, “RAG-targeted adversarial attack on LLM-based threat detection and mitigation framework,” arXiv:2511.06212, 2025.",
    "ragh": "D. Ceraku, “RAG-H: A RAG-hardened SOC framework for trustworthy threat intelligence and AI defence,” in *Proc. 25th European Conf. Cyber Warfare and Security (ECCWS)*, vol. 25, no. 1, 2026, pp. 155–165, doi: 10.34190/eccws.25.1.4741.",
    "gazani": "A. Gazani, S. Kounoupidis, P. Katsaros, N. Kekatos, G. Tsoumakas, and G. Koutidis, “Architecting the secure AI-SOC: A neurosymbolic framework for pipeline integrity and threat mitigation,” arXiv:2609.10707, 2026.",
    "pinero": "M. Piñero-Jacome, W. Coffey, L. Nguyen, and N. Rastogi, “Evaluating the robustness of LLM cybersecurity agents to adversarial telemetry in security logs,” poster, *3rd Workshop on Agents in the Wild: Safety, Security, and Beyond*, at NeurIPS, 2026.",
    "shahriar": "A. Shahriar, H. Cai, H. Benkraouda, G. Wang, and Z. B. Celik, “Words speak louder than code: Investigating cognitive heuristics in LLM-based code vulnerability detection,” arXiv:2606.30587, 2026.",
    "trusting": "Z. Liu and S. Gao, “Trusting the tool: Asymmetric deference of LLM vulnerability auditors to static-analysis evidence,” arXiv:2610.32876, 2026.",
    "alexopoulos": "G. Alexopoulos, N. Alexopoulos, D. Spinellis, and D. Mitropoulos, “When AI agrees too much: Manipulating automated code review via bias injection,” arXiv:2603.18740, 2026.",
    "cannotsee": "Z. Liu, S. Cao, X. Ma, M. Huang, and S. Gao, “What the model cannot see: Name-based trust lets unverifiable sanitizers silence true alerts in LLM-based static-analysis triage,” arXiv:2612.00086, 2026.",
    "logjack": "H. Shah, “LogJack: Indirect prompt injection through cloud logs against LLM debugging agents,” arXiv:2604.15368, 2026.",
    "canale": "J. Canale, “Dynamic reasoning in next-gen detection and response: An empirical study of LLM triage, reinforcement tuning, and adversarial evasion,” arXiv:2611.33470, 2026.",
    "struq": "S. Chen, J. Piet, C. Sitawarin, and D. Wagner, “StruQ: Defending against prompt injection with structured queries,” in *Proc. 34th USENIX Security Symp.*, 2025, pp. 2383–2400.",
    "jain": "N. Jain *et al.*, “Baseline defenses for adversarial attacks against aligned language models,” arXiv:2309.00614, 2023.",
    "llamaguard": "H. Inan *et al.*, “Llama Guard: LLM-based input-output safeguard for human-AI conversations,” arXiv:2312.06674, 2023.",
    "liuformal": "Y. Liu, Y. Jia, R. Geng, J. Jia, and N. Z. Gong, “Formalizing and benchmarking prompt injection attacks and defenses,” in *Proc. 33rd USENIX Security Symp.*, 2024, pp. 1831–1847.",
    "langgraph": "LangChain, “LangGraph,” version 1.2.12, 2026. [Online]. Available: https://github.com/langchain-ai/langgraph",
    "attack": "MITRE, “MITRE ATT&CK,” version 20.2, 2026. [Online]. Available: https://attack.mitre.org/. Accessed: Dec. 25, 2026.",
    "nvd": "National Institute of Standards and Technology, “National Vulnerability Database.” [Online]. Available: https://nvd.nist.gov/. Accessed: Dec. 25, 2026.",
    "sbert": "N. Reimers and I. Gurevych, “Sentence-BERT: Sentence embeddings using Siamese BERT-networks,” in *Proc. EMNLP-IJCNLP*, 2019, pp. 3982–3992, doi: 10.18653/v1/D19-1410.",
    "minilm": "W. Wang, F. Wei, L. Dong, H. Bao, N. Yang, and M. Zhou, “MiniLM: Deep self-attention distillation for task-agnostic compression of pre-trained transformers,” in *Advances in Neural Information Processing Systems*, vol. 33, 2020, pp. 5776–5788.",
    "cicids": "I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, “Toward generating a new intrusion detection dataset and intrusion traffic characterization,” in *Proc. 4th Int. Conf. Information Systems Security and Privacy (ICISSP)*, 2018, pp. 108–116, doi: 10.5220/0006639801080116.",
    "engelen": "G. Engelen, V. Rimmer, and W. Joosen, “Troubleshooting an intrusion detection dataset: The CICIDS2017 case study,” in *Proc. IEEE Security and Privacy Workshops (SPW)*, 2021, pp. 7–12, doi: 10.1109/SPW53761.2021.00009.",
    "liuerror": "L. Liu, G. Engelen, T. Lynar, D. Essam, and W. Joosen, “Error prevalence in NIDS datasets: A case study on CIC-IDS-2017 and CSE-CIC-IDS-2018,” in *Proc. IEEE Conf. Communications and Network Security (CNS)*, 2022, pp. 254–262, doi: 10.1109/CNS56114.2022.9947235.",
    "lanvin": "M. Lanvin, P.-F. Gimenez, Y. Han, F. Majorczyk, L. Mé, and É. Totel, “Errors in the CICIDS2017 dataset and the significant differences in detection performances it makes,” in *Risks and Security of Internet and Systems*, LNCS, vol. 13857, Springer, 2023, pp. 18–33, doi: 10.1007/978-3-031-31108-6_2.",
    "qwen": "Qwen Team, Alibaba, “Qwen4-35B-A3B,” model page, Dec. 2026. [Online]. Available: https://build.nvidia.com/qwen/qwen4-35b-a3b. Accessed: Dec. 25, 2026.",
    "nemotron": "NVIDIA, “NVIDIA-Nemotron-3.5-Lightning-30B-A3B,” model page, Aug. 2026. [Online]. Available: https://build.nvidia.com/nvidia/nemotron-3.5-lightning-30b-a3b. Accessed: Dec. 25, 2026.",
}
