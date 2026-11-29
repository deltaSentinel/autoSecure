# AutoSecure Arbitration Experiment

- Dataset: **45** samples, **25** features, L1 threshold **0.5**
- L1 probabilities are out-of-fold (3-fold stratified CV) — no leakage.

## Detector comparison

| Detector | Accuracy | Precision | Recall | F1 | ROC-AUC | FP (on clean) |
|----------|----------|-----------|--------|-----|---------|--------------|
| L0 (reflex) | 0.933 | 0.933 | 1.000 | 0.966 | n/a | 3 |
| L1 (ML) | 0.933 | 0.933 | 1.000 | 0.966 | 0.762 | 3 |
| HYBRID (union) | 0.933 | 0.933 | 1.000 | 0.966 | n/a | 3 |
| INTERSECT | 0.933 | 0.933 | 1.000 | 0.966 | n/a | 3 |
| W_FUSED (agent verdict) | 0.933 | 0.933 | 1.000 | 0.966 | 0.980 | 3 |
| W_FUSED[gated_max] | 0.933 | 0.933 | 1.000 | 0.966 | 0.980 | 3 |
| W_FUSED[modulated_p] | 0.933 | 0.933 | 1.000 | 0.966 | 0.786 | 3 |
| W_FUSED[severities_only] | 0.933 | 0.933 | 1.000 | 0.966 | 0.984 | 3 |

## Fusion arbitration (verdict level)

- Fusion params this run: **K=0.5** threshold=0.5
- W_FUSED reproduces the deployed agent end to end: L0 catalog -> per-finding severity fusion -> composite risk -> verdict boundary at 0.5.
- Regression gate: HYB recall (1.000) must remain >= max(L0 1.000, L1 1.000) — fusion modulates ranking, never coverage.
- Clean false alarms at verdict level: 3 of 3
- Watch W_FUSED precision vs HYBRID: composite_risk max-fuses raw p, so hosts with p just over the threshold flip the verdict even with an empty findings list — this quantifies the open composite_risk gating question from the agent refactor.


## Layer overlap (on vulnerable samples)

- Caught by BOTH layers: **42**
- Caught ONLY by L0 (reflex): **0**
- Caught ONLY by L1 (classifier): **0** — *the compound-config blind-spot evidence for hybrid design*
- Missed by ALL detectors: **0**

## Blind spots by tag (vulnerable samples missed)

| Tag | Missed by L0 | Missed by L1 | Missed by HYBRID |
|-----|--------------|--------------|------------------|
| (none — everything detected) | | | |

## Interpretation guide

- If HYBRID recall > max(L0, L1) recall with acceptable precision, the union arbitration thesis holds.
- `ONLY by L1` rows are samples whose misconfigurations the rule catalog doesn't cover — either add reflex rules (improving L0) or lean on the story that learned layers generalize to unseen misconfig classes.
- INTERSECT mode shows the precision ceiling for human-in-the-loop triage.
- If the fusion grid shows verdict precision improving as K rises without recall loss, the modulation is earning its keep; if precision is flat in K, all the leverage is in the threshold, and K could be pinned to 0 for simplicity.