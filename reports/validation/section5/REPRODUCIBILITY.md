# Reproduction

Use the exact reviewed evaluator and the registered frozen bundle.
The technical checkout is dev a9a7a4e82ce9cfc49f50a2671943f22d80896899.
Verify the evaluator SHA-256 and rule sources before scoring.

Use the PR #21 handoff and PR #23 private forensic bundle through the internal reviewer workflow.
The Section 5 closeout bundle contains the adjudication and population templates,
the reviewed coverage conditions and the evaluator command for signed inputs.
Require trusted human decision and scope attestations before scoring.
Preserve evaluation_input_manifest.json, evaluation_readiness.csv, evaluation_metrics.csv, confusion_matrices.csv, official-evaluation-report.md and the scoring receipt.
Report per-cohort split, rule lock, and selective scope with the relevant coverage.
If prerequisites are open, retain N/A in official-results.csv.
