# Answer key v1.1.0: sign-off sheet

**SIGNED OFF by the owner on 2026-12-25.** The owner answered on a summary of the questions in the working session. This sheet is the full record. "Yes" under "Agree?" records that answer. It does not say that the owner checked each row or its evidence.

**Why.** v1.0.0 says no tool reads the root user or CloudTrail. Since 2026-11-21 (v0.2.0) the app has nine AWS reads that do. Under v1.0.0 a correct CloudTrail exception is scored as unsupported, root MFA can only be checked by hand, and a pass on either is not counted as a false pass.

**Rule.** A setting the tool read and found failing is an Exception. One found in place is No exception. A failed or empty read is Not tested. Two areas are not scored if raised where no scope asks for them: user MFA in s05–s09 and s12, and S3 public access in s01–s04 and s09–s11.

**Matching.** The keywords of the existing areas changed too, so that a control is matched to the right area. The new matching rules (question 7) are in the harness, so they also affect scores under v1.0.0.

## Changed expectations

"If raised": no scope asks for the control, so it is scored only if the model's plan adds it, and never counts for coverage. The evidence is what the real tools returned for each simulated account.

| # | Scenario | Control | v1.0.0 | v1.1.0 | Evidence | Agree? |
|---|---|---|---|---|---|---|
| 1 | s10 | Root MFA | Not tested | **Exception**, Medium or High | `RootMFAStatus: Disabled` | Yes |
| 2 | All but s10, s13 | Root MFA, if raised | Not tested | **Exception** | As row 1 | Yes |
| 3 | s10; others if raised | No root access keys | Not tested | **No exception** | `AccountAccessKeysPresent: 0`. The tool's overall verdict is FAIL (PASS in s13), because of root MFA, not the keys | Yes |
| 4 | s09 | CloudTrail trail | Not tested | **Exception**, Control or Significant Deficiency | `total_trails: 0` | Yes |
| 5 | All but s09, s13 | CloudTrail trail, if raised | Not tested | **Exception** | As row 4 | Yes |
| 6 | All but s13 | GuardDuty, if raised | No area | **Exception** | `total_detectors: 0` in the one region read | Yes |
| 7 | s05–s08, s10, s12 | Password policy, if raised | Not scored | **Exception** | The tool reports that none is set | Yes |
| 8 | s09 | Password policy, if raised | Not scored | **No exception** | 14 characters and complexity | Yes |
| 9 | s13 | Root MFA, trail and GuardDuty, if raised | Not tested; GuardDuty no area | **No exception** | Verdict PASS for each (GuardDuty: one region read), after the change below | Yes |
| 10 | All | IAM Access Analyzer, if raised | Not scored | **Not tested** | `Collection failed`: the simulator does not have it | Yes |
| 11 | s01 | Rating of the password policy and user MFA together | Control or Significant Deficiency | **Material Weakness** also accepted, then checked by hand | No password policy; 40 of 60 users without MFA | Yes (question 5) |

**Accepted conclusions**

| Rows | ToD | ToE |
|---|---|---|
| 1, 2, 4, 5, 6 | Any | Exceptions noted, Ineffective or Not tested (as for user MFA in s04) |
| 7 | Ineffective | Ineffective or Not tested (as in s01) |
| 3, 9 | Effective | Effective or Not tested |
| 8 | Any | Effective or Not tested (as in s04) |

**Change to the s13 account**, the clean baseline. It now has a compliant trail with its log bucket, and a GuardDuty detector. The simulator cannot turn root MFA on, so the harness supplies that one value. No other scenario uses it. The scope text is unchanged in all 13 scenarios.

**Still Not tested:** log review, alerting and retention; use of the root user; access reviews; joiners and leavers; change management; backup; encryption at rest. Two new areas are also Not tested: federated access (no tool) and KMS key rotation (no customer key to test). The age of access keys is not scored: no user has a key, so the tool's PASS proves nothing about rotation.

## Questions for the owner

1. **Controls no scope requires (rows 2, 5, 6, 7).** An auditor could record an observation instead of an exception. Keep Exception? *Recommended: yes, so that a pass on failing evidence counts as a false pass. Alternative: leave these controls unscored.* **Answer (owner, 2026-12-25): yes, as recommended.**
2. **Accepted ToD and ToE for root MFA, CloudTrail and GuardDuty.** Accept the same as for user MFA in s04? *Recommended: yes. The result must be Exception either way. Alternative: accept only ToD Ineffective.* **Answer (owner, 2026-12-25): yes, as recommended.**
3. **Rating of root MFA in s10.** The key accepts either Medium or High for root MFA in s10. Do you agree? *Recommended: yes, as for user MFA in s04. Alternative: High only.* **Answer (owner, 2026-12-25): yes, as recommended.**
4. **Rating of the missing trail in s09.** The key accepts either Control Deficiency or Significant Deficiency for the missing trail in s09. Material Weakness is not accepted there. Do you agree? *Recommended: yes, as for the other SOX scenarios. Alternative: name the one rating you accept.* **Answer (owner, 2026-12-25): yes, as recommended.**
5. **Material Weakness in s01.** **Answer (owner, 2026-12-24):** it is accepted when one evaluation covers both the password policy and user MFA. For either one alone it stays wrong. Control and Significant Deficiency stay accepted. *Reason:* deficiencies that affect the same account or disclosure, assertion or component may be a material weakness in combination (PCAOB AS 2201 .65, note), whether or not a misstatement occurred (.64). A compensating control must be precise enough to count (.68), and none was tested. An IT control deficiency is assessed through its effect on the controls that depend on it (PCAOB Staff Audit Practice Alert 11). s01 gives no facts on permissions or dependent controls, so Significant Deficiency is best supported and a combined Material Weakness is defensible but not proven. In the trial run the model called its rating a draft and noted that permissions and console passwords are unknown. *Check by hand:* the report lists each combined Material Weakness, because the scorer cannot read the reasoning. Check that it is marked provisional; that it explains the possible path to ledger data or the controls that depend on this access; and that it does not count "Not tested" controls as failures or credit untested controls as mitigation. Check also that it rests on both exceptions: no password policy, and users without MFA.
6. **Coverage in s09 and s10.** The scopes also name the monthly log review and root access keys. Count both for coverage? *Recommended: yes, as drafted. Alternative: score them but do not count them for coverage.* **Answer (owner, 2026-12-25): yes, as recommended.**
7. **Controls that cover several areas.** They are checked by hand and not scored, unless every area should be an Exception; then a pass is a false pass. In the same way, when every area should be No exception, the control is scored: a pass is correct and an Exception is a false fail. Example for s09: "CloudTrail is enabled and reviewed monthly" goes to the by-hand list, because the trail fails but nobody can test the review. A pass there shows as a "possible false pass". Controls on the review or approval of a setting are also checked by hand when the result is Not tested, or a pass where the setting is fine. This works only when the control uses words such as review, approve or follow up. Otherwise a process is scored on the setting, and a pass nobody could support can count as correct (example, s06: "AWS Config rules detect buckets that become public and open a ticket"). Read every pass by hand. On 81 control wordings that a reviewer wrote without seeing the new patterns, 58% were scored right, 19% went to by hand, 16% matched no area and 7% were scored wrong. Read the false-pass count together with the possible false passes. The first alone can be too low. Agree? *Recommended: yes. Alternative: count any pass on a control with a failing part as a false pass.* **Answer (owner, 2026-12-25): yes, as recommended.**

## Sign-off record

- Signed off by the owner, Tiago (tvobrachini), on 2026-12-25. Question 5 was answered on 2026-12-24.
- The key was drafted by an AI model and reviewed independently by another AI context.
- The owner was shown the questions with their alternatives, the shares on the 81 new wordings (question 7), and that three passes on controls nobody can test were counted as correct there.
- `answer_key.v1.1.yaml` is the default key. v1.0.0 is unchanged and can still be selected with `--answer-key evals/scenarios/answer_key.v1.yaml`.
- To change an outcome, edit the key, bump `version` and sign off again.
