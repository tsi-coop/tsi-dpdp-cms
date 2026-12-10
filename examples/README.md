# Examples

- `policy/`: example consent policies (JSON), one per organisation and persona, ready to upload in the DPO console.
- `ropa/`: the DPO's RoPA blueprint (`.txt`) for each policy, which the derived RoPA is checked against.
- `integration/`: sample website integrations (hosted widget, the website's own banner, Google Tag Manager).
- `legal/`: a sample legal evidence report.

## Legal basis: not legally reviewed

Every purpose in the example policies names its legal basis (`legal_basis_type`), and every purpose that does not
rest on consent names its DPDP Act s.7 clause (`legitimate_use_clause`) and why it applies
(`legitimate_use_justification`). The blueprints record the same decisions in their `LEGAL BASIS BY PURPOSE` section.

**These bases, clauses and justifications are illustrative and have not been reviewed by counsel.** They show how
to record a decision, not which decision is right for an organisation. A fiduciary must have its own counsel confirm
the basis of each purpose before relying on it. The
[Implementation Guide](../docs/guides/implementation-guide.md#step-3-legal-basis-for-each-purpose-consent-or-s7)
explains how to choose and record a basis, and what the CMS does with it.

Every example policy passes the checks a new version meets on upload (`ExamplePoliciesTest`).
