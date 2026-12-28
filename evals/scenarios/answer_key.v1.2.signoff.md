# Answer key v1.2.0: sign-off sheet

**SIGNED OFF by the owner on 2026-12-27.** The owner answered on a summary in the working session. This sheet is the full record. The answer does not say that the owner checked each wording.

**Why.** In the rehearsal of s11 on 2026-12-27 (simulated AWS), the plan contained a control that begins "Access to the billing system is reviewed quarterly". v1.1.0 did not recognise it as an access review, so the report listed it as unmatched.

**Change.** One keyword for the area *Periodic user access review* (weight 5):

`(?<!public )\baccess to ((?!\b(is|are)\b)[^.;]){1,80}\b(is|are) (\w+ )?reviewed\b`

Everything else is v1.1.0: areas, scenarios, planted accounts and expected outcomes. An access review is still expected to be "Not tested", because no tool reads review sign-offs. A test compares the two files.

## Effect

Compared with v1.1.0 on 142 texts in all 13 scenarios: 99 from the tests, 21 from the 2026-12-27 rehearsals, 12 from the replay data and 10 written to probe the new keyword.

| Control | v1.1.0 | v1.2.0 |
|---|---|---|
| Access to the billing system is reviewed quarterly (rehearsal and probe) | No area | Access review |
| Access to CloudTrail logs is reviewed weekly (probe) | Log review | Access review and log review: checked by hand |
| Access to the root user is reviewed after each use (probe) | Root user | Access review and root user: checked by hand |

No other text changed. "Access to source code is restricted, and changes are reviewed before deployment" is still change management.

**The false-pass count can go down.** A control that names both a setting a tool can read and a review of the access to it now covers two areas, so it is checked by hand. A wrong pass on it is then listed as a *possible* false pass, not as a false pass. Example (s01): "Access to the AWS console requires MFA for every IAM user and is reviewed monthly", passed although users have no MFA. v1.1.0 counts a false pass; v1.2.0 lists it for a check by hand. The report's headline shows both counts. Do not compare false-pass rates between the two versions without them.

**Independent check.** A reviewer (another AI context) wrote 30 wordings before seeing the keyword:

| | v1.1.0 | v1.2.0 |
|---|---|---|
| 15 access reviews: matched to access review | 5 | 8 |
| 15 access reviews: checked by hand, access review listed | 0 | 1 |
| 15 access reviews: missed | 10 | 6 |
| 15 other controls: newly matched to the wrong area | – | 1 |
| 15 other controls: matched before, now checked by hand | – | 1 |

- **Still missed, for example:** "review of access to the billing AWS account", "review who has access", "entitlements are certified".
- **Wrong area:** "Code changes that affect access to customer data are reviewed by a second developer" is change management and now matches access review. Both are expected to be "Not tested", so its score is the same.
- **Now by hand:** "Trust policies of roles that give the identity provider access to AWS are reviewed" was matched to federated access. Neither area can be tested by a tool.

## Question for the owner

1. Sign off v1.2.0 with this keyword and make it the default? *Recommended: yes. Alternative: keep v1.1.0 and check such controls by hand.* **Answer (owner, 2026-12-27): yes to both.**

The summary showed the table of the 30 wordings, that the false-pass count can go down (with the MFA example), a wording that is still missed, and the one wrong match. It did not show the control that is now checked by hand (last row of the table); that row was added after the sign-off.

To change an outcome, edit the key, bump `version` and sign off again.
