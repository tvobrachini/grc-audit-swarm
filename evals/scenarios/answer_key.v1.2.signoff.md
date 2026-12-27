# Answer key v1.2.0: sign-off sheet

**DRAFT. Not signed off yet.** v1.1.0 stays the default until the owner signs this.

**Why.** In the rehearsal of s11 on 2026-12-27 (simulated AWS), the plan contained the control "Access to the billing system is reviewed quarterly". v1.1.0 did not recognise it as an access review, so the report listed it as unmatched.

**Change.** One keyword for the area *Periodic user access review* (weight 5):

`\baccess to ((?!\b(is|are)\b)[^.;]){1,80}\b(is|are) (\w+ )?reviewed\b`

Everything else is v1.1.0: areas, scenarios, planted accounts and expected outcomes. An access review is still expected to be "Not tested", because no tool reads review sign-offs. A test compares the two files.

## Effect

Compared with v1.1.0 on 144 texts in all 13 scenarios: 99 from the tests, 23 from the 2026-12-27 rehearsals, 12 from the replay data and 10 written to probe the new keyword.

| Control | v1.1.0 | v1.2.0 |
|---|---|---|
| Access to the billing system is reviewed quarterly (rehearsal and probe) | No area | Access review |
| Access to CloudTrail logs is reviewed weekly (probe) | Log review | Access review and log review: checked by hand |
| Access to the root user is reviewed after each use (probe) | Root user | Access review and root user: checked by hand |

Nothing else changed. "Access to source code is restricted, and changes are reviewed before deployment" is still change management.

**Limit.** The probes were written by the author of the keyword. Other wordings of an access review can still be missed, for example "Each quarter, owners confirm who can use the billing system".

## Question for the owner

1. Sign off v1.2.0 with this keyword and make it the default? *Recommended: yes. Alternative: keep v1.1.0 and check such controls by hand.*
