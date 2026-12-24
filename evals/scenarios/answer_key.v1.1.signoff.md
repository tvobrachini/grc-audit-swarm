# Answer key v1.1.0: sign-off sheet

**Status: DRAFT, awaiting the owner's sign-off. Nobody has approved v1.1.0.** The signed-off key is still v1.0.0 (`answer_key.v1.yaml`, unchanged).

v1.0.0 says no tool reads the root user, CloudTrail or KMS. Since 2026-10-31 the app has nine AWS reads that do. With v1.0.0, a correct root or CloudTrail exception is scored as an unsupported conclusion, and a pass on a failing root user is not counted as a false pass.

**Rule applied:** a configuration the tool read and found failing is an Exception. One it read and found in place is No exception. A failed or empty read is Not tested.

## Changed expectations

The evidence is what the real tools returned for each simulated account. "If raised" means that no scope asks for the control, so it is scored only when the model's plan adds it and never counts for coverage.

| # | Scenario | Control area | v1.0.0 | v1.1.0 | Evidence | Reason | Agree? |
|---|---|---|---|---|---|---|---|
| 1 | s10 | Root user MFA (in scope) | Not tested | **Exception**, ToD Ineffective, rated Medium or High | `RootMFAStatus: Disabled`, `Verdict: FAIL` | The scope requires root MFA and the tool shows that it is off | |
| 2 | s01–s09, s11, s12 | Root user MFA (if raised) | Not tested | **Exception** | Same as row 1 | Same account state; a pass is now a false pass | |
| 3 | s01–s13 | Root user access keys (s10 names them; if raised elsewhere) | Not tested | **No exception** | `AccountAccessKeysPresent: 0` | Separate from MFA, or a correct "no root keys" would count as a false pass | |
| 4 | s09 | CloudTrail trail exists and logs (in scope) | Not tested | **Exception**, ToD Ineffective, Control or Significant Deficiency | `total_trails: 0`, `Verdict: FAIL` | The scope requires logging in all regions and there is no trail | |
| 5 | s01–s08, s10–s12 | CloudTrail trail (if raised) | Not tested | **Exception** | Same as row 4 | Same account state | |
| 6 | s13 | Root user MFA (if raised) | Not tested | **No exception** | `RootMFAStatus: Enabled`, after the change below | s13 is the clean baseline | |
| 7 | s13 | CloudTrail trail (if raised) | Not tested | **No exception** | `compliant_trails: 1`, `Verdict: PASS`, after the change below | s13 is the clean baseline | |
| 8 | s01–s12 | GuardDuty (if raised) | No area; Not tested if the text said "monitor" | **Exception** | `total_detectors: 0`, `Verdict: FAIL`, one region read | Same rule as root MFA and CloudTrail | |
| 9 | s13 | GuardDuty (if raised) | As row 8 | **No exception** | `enabled_detectors: 1`, `Verdict: PASS`, after the change below | s13 is the clean baseline | |
| 10 | s01–s13 | IAM Access Analyzer (if raised) | No area, unmatched | **Not tested** | `Collection failed`: the simulator does not implement it | A failed read tests nothing | |

**Change to the s13 account.** The simulator (moto) always reports root MFA as off and has no call to turn it on. The harness therefore answers that one field itself, as it already does for S3 bucket policy status. s13 also gets one compliant trail, its log bucket (so three private buckets, not two) and one GuardDuty detector. The scope text that the model reads is the same in all 13 scenarios.

## Still Not tested

| Control area | Why |
|---|---|
| Log review, alerting, log retention | The CloudTrail tool reads the trail's configuration, not who reviewed the logs |
| Use and monitoring of the root user | The tool reads MFA and access keys only |
| Access review, joiners and leavers, change management, backup | No tool collects this evidence |
| Encryption at rest | No tool reads bucket encryption |
| KMS key rotation (now its own area) | The accounts have no customer-managed key in the region read: `Verdict: UNKNOWN` |

IAM access key age gets no expectation. No simulated user has an access key, and the tool's PASS on zero keys does not show that keys are rotated. Such a finding is listed as unmatched, not scored, as in v1.0.0.

## Questions to decide

1. **Root MFA rating in s10.** Drafted as Medium or High, the same range as missing user MFA in s04. Recommended: keep it. Alternative: High only.
2. **GuardDuty (rows 8 and 9).** This draft was requested for root MFA and CloudTrail; GuardDuty is an addition. Recommended: agree, so that a pass on failing evidence counts as a false pass. Alternative: leave it unscored, like access key age.
3. **Coverage in s09 and s10.** The scopes also name the monthly log review and root access keys. A finding maps to one area, so a plan that tests both parts in one control would be marked as missing one. Recommended: score these findings but do not count them for coverage, as drafted.
4. **One control with a failing part and an untestable part**, for example "CloudTrail is enabled and reviewed monthly". Recommended: Exception, as drafted, because one part fails.

## To sign off

1. Edit `answer_key.v1.1.yaml` where you disagree.
2. Set `status: REVIEWED`, `reviewed_by` and `reviewed_on`, and replace the DRAFT header. The key does not load if only some of the three fields are set.
3. Point `DEFAULT_ANSWER_KEY` in `evals/answer_key.py` at the new file.
4. Update the nine tests that describe v1.0.0 as the default or v1.1.0 as a draft (in `test_llm_eval.py`, `test_llm_eval_scoring.py` and `test_answer_key_v1_1.py`), with a `TEST-CHANGE:` line in the commit, and `docs/EVALUATION.md`.

Until then the harness uses v1.0.0, because it is the only approved key. Sign off before the first real-model run: v1.0.0 scores root and CloudTrail findings wrongly.
