# Examples

- `policy/`: sample consent policies (JSON), one per organisation and persona. Ready to upload in the DPO console.
- `ropa/`: the DPO's RoPA blueprint (`.txt`) for each policy. The RoPA the CMS derives is checked against it.
- `integration/`: sample website integrations: the hosted widget, the website's own banner, and Google Tag Manager.
- `legal/`: a sample legal evidence report.
- `demo/sunrise-books/`: the demo kit for the tour and the "in action" video. The values, files and sample customers they use.

## Legal basis: not legally reviewed

Every purpose in the sample policies names its legal basis (`legal_basis_type`). A purpose not based on consent also names its DPDP Act s.7 clause (`legitimate_use_clause`) and why it applies (`legitimate_use_justification`). The blueprints record the same decisions in their `LEGAL BASIS BY PURPOSE` section.

These bases, clauses and reasons are samples. Counsel has not reviewed them. They show how to record a decision, not which decision is right for an organisation. Have your own counsel confirm the basis of each purpose before you rely on it. The [Implementation Guide](../docs/guides/implementation-guide.md#step-3-legal-basis-for-each-purpose-consent-or-s7) explains how to choose and record a basis, and what the CMS does with it.

The Hindi, Tamil, Telugu and Kannada texts also need a native speaker's review.

Every sample policy passes the checks a new version must meet on upload (`ExamplePoliciesTest`).
