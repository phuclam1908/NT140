# Reproduction

Scoring uses the frozen inputs from dev `a9a7a4e82ce9cfc49f50a2671943f22d80896899`
and `scripts/lam_evaluation.py` with SHA-256
`721263dc38956f29b3cd28ce1a6b50d17c2a74200e955d093872dc62ff83d820`.
See the [evaluation protocol](../lam/evaluation_protocol.md) and
[official-results.csv](official-results.csv) for the split and rule lock of each cohort.

## Reviewer scope

| Closeout reference | Recorded reviewer approval | Certified scope and scoring result |
|---|---|---|
| `s04-rule-006-20261220T123512Z` | `thithikawaii`, 2026-12-20 12:35:12 UTC | Development census of 28 directed 60-second connection-start windows in the frozen extraction on 2011-08-15, [10:13, 11:19) UTC. The complete alert universe contains one alert with the existing PR #22 POSITIVE decision. The other 27 truth labels stay UNKNOWN and both class universes remain open. Precision 1/1 and coverage 22/28. |
| `s04-rule-007-20261220T123512Z` | `thithikawaii`, 2026-12-20 12:35:12 UTC | Development census of 28 windows with the same unit and interval under the RULE-007 lock. The complete alert universe contains one alert with the existing PR #22 POSITIVE decision for this rule, on the same underlying flow as RULE-006. The other 27 truth labels stay UNKNOWN and both class universes remain open. Precision 1/1 and coverage 28/28. |
| `ctu6-benign-1-rule-006-20261220T154649Z` | `thithikawaii`, 2026-12-20 15:46:49 UTC | Validation census of 273 directed windows tied to 1,200 Zeek records in the observed relative-clock capture. All 273 target-negative labels were approved and the empty alert and positive universes were certified. The 263 NO_ALERT decisions yield TN=263, FP=0 and selective FPR 0/263. The 10 UNKNOWN predictions give coverage 263/273 and full FPR N/A. |

The closeout attestations record the reviewer's independence from rule design and tuning
and authorization by the project team. For S04 the earlier
[dev population manifest](../lam/independent_review/population_manifest.json) leaves
alert completeness open. The closeout attests it separately for each rule and
covers the 28 frozen windows per rule, excluding the additional packet-only windows.
For CTU6, the closeout adds the human decisions and universe certification to
the frozen predictions from the PR #21 handoff. The signed scope covers the observed
relative-clock capture.

## SHA-256 for the existing internal artifacts

Resolve each closeout reference under `official-evaluation/<reference>/` in the
Section 5 closeout handoff. The existing human approval records are stored as
`human-scope-attestation.json` and bound to `human-decisions.csv`. For S04 the
PR #22 signed decisions remain the source of both positive labels. For CTU6 the
decision CSV carries the 273 approvals and the evaluator input manifest binds
their normalized truth file.

| Artifact | S04 RULE-006 | S04 RULE-007 | CTU6 RULE-006 |
|---|---|---|---|
| `human-scope-attestation.json` | `c39bf7efdcf9e58e4bd017e1739d013cbdfc054f3cc2c71c0f970f1432ad93b0` | `b5cd6ac40b0147f6dee654f9f148afbaef28d729dce0cfb5d1f6304995dd6656` | `27dfbc177856e63ff573b5cd9a62bd9261e83277fc03f332bb1f3655fd3ab488` |
| `human-decisions.csv` | `8c112a787b6a9fac781df63d8594c18d981625b6263bd751f9bfd19bcac83ab4` | `8b588fbd5a7fb02c78f45ccf96e1f10f56a9856fd99eda1da4ecd7447f0fc9e3` | `54155e52c0dd0d17f66bf84e08e31ee2f080aa54d97135fe7dd0bb6e1bf59e13` |
| Ground-truth source in `truth_sources` | `297f9c7a3c23c1cbcfa8fdac405ba55f0aecfce33a6fbfcc26dfbca871b01aae` | `297f9c7a3c23c1cbcfa8fdac405ba55f0aecfce33a6fbfcc26dfbca871b01aae` | `5b270cc85c937cedf6a183ac479d4dfcd0ae1dd8d9cf4244fc2819e8524e576f` |
| `population-manifest.json` | `ade9f1091ae0c7d929c3c5bba602db090dedf8e064ed4396c6dd08094174c38c` | `7c09acca348a31e70337ded03755dae63e8b700bd43861085874f9801986f76d` | `fa2b9802505856b77a78b97ac4c48de8a292cceef591b21f1f22a02e21be8024` |
| `evaluation_input_manifest.json` | `8512cab0d5a614b3e44997523b82ceda72d826a95b08ecb440e9953c58eaec66` | `42c4cb7c8fae3b90616fccf227961f70e699e0853c7c7b8e7939b009d5f2783d` | `ef1811fdac2e01e50dadfd3658f616ad0ae6f2e83f70afc399aafc72b40d4313` |
| `scoring-receipt.json` | `96040dd0be5e1115f004aa6c5696ff462b5256d81fec4e3f13b2991c02305376` | `63045393dc5dcd62f431c19d952636fa157dbcec0a4ff724298a6a51561df9de` | `817dab0d14e38fc1eeaa860263b1e70b42f3ac0c8857d086cc2dbb2fa1dd9ebc` |

## Replay scoring

1. Obtain the named closeout receipt directory, matching `internal-cohort-intake/<alias>/`
   and frozen root through the internal reviewer workflow. The alias is the reference
   without its UTC timestamp suffix. Use `bundle.json` to locate the frozen root
   and evaluator, preserving all relative paths inside the frozen root.
2. Verify the files above and every checksum in the receipt and input manifest.
   Match the attestation to the split, population, rule lock, decision CSV and
   certified universes. Use the signed input directory
   `nt140-signed-runs/<attestation SHA-256>/` under the frozen root.
3. Set the PowerShell variables to the resolved paths and use a fresh output
   directory. Replay the scoring stage with the saved signed cohort and ledger.

```powershell
$signedRun = Join-Path $frozenRoot "nt140-signed-runs/$attestationSha256"
python -B $engine --repo-root $frozenRoot --config (Join-Path $intake 'config.json') --cohorts (Join-Path $signedRun 'cohorts.json') --ledger (Join-Path $signedRun 'adjudication-ledger.csv') --out $freshOutput
```

4. Compare the SHA-256 of the new `evaluation_input_manifest.json`,
   `evaluation_metrics.csv`, `evaluation_readiness.csv` and `confusion_matrices.csv`
   with the receipt's `sha256` entries. All four files matched byte for byte
   in the PR #25 review recheck for each of the three cohorts.

Only aggregate results and references/checksums are published here. Signed
inputs, per-event outputs, PCAPs and raw logs remain in the internal handoff.

## Lumma reporting gate

The frozen T1571 slice contains eight TCP/80 cleartext HTTP transactions with
0 ALERT, 8 NO_ALERT and coverage 8/8. FPR and selective FPR are N/A under the
protocol pending benign HTTP controls on standard and non-standard ports with
matching feature visibility. See the [PR #23 audit](../thi/lumma-holdout/final_pre_pr_audit.md#điều-kiện-certification-và-metric).
