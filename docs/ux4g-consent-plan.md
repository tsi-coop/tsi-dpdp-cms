# Plan: align with the UX4G consent and declaration pattern

Status: not started. Written 17 December 2026, after v0.7.
Source: https://www.ux4g.gov.in/patterns/consent-declaration (UX4G Design System 3.0, Service Pattern, Group 2).

## What the pattern asks for

The page is short. It has three patterns and an accessibility checklist aimed at WCAG 2.1 Level AA.

- Consent capture. Informed, granular consent in plain language. Opt in per use, an easy way to decline, and a timestamped consent log.
- Data sharing consent. What is shared, why, with whom and for how long. Manage, withdraw and review the sharing history.
- Declaration before submission. The person confirms the details are correct before the submit button works.

Accessibility items on the page:

- Each consent is a real checkbox with a visible, associated label.
- Required consents are marked with an asterisk and `aria-required="true"`.
- Consent is never pre-ticked.
- Grouped consents use `fieldset` and `legend`.
- Purpose, recipients and retention are in plain language. Legal terms are explained inline.
- The text stays readable at 200% zoom.
- Withdraw controls work with a keyboard. The impact of withdrawal is announced with `aria-live="polite"`.
- Confirmation dialogs trap focus, and Escape cancels.
- Status is shown by text, not by colour or icon alone.
- Submit stays disabled until the declaration is ticked, and the reason is announced.

The page gives no wording templates, layout rules, error messages or mobile rules. Those may be in the Storybook pages it links. They have not been read:

- https://web.ux4g.gov.in/?path=/story/ux4g-patterns-consent-declaration-consent-history--fullscreen-1
- https://web.ux4g.gov.in/?path=/story/ux4g-patterns-consent-declaration-data-sharing-consent--fullscreen-1
- https://web.ux4g.gov.in/?path=/story/ux4g-patterns-consent-declaration-declaration--fullscreen-1

## Where we are now

This comes from reading the code. No accessibility tool has been run yet.

Already met:

- Nothing is pre-ticked in the widget or the rights portal.
- The widget has equal Accept and Reject buttons.
- Consent is per purpose, in 22 languages.
- The widget's details panel shows the legal basis, data used, recipients and retention.
- The rights portal has a consent history with timestamps, and a lookup of what withdrawal means.
- The widget and portal dialogs trap focus and close with Escape.
- Status is shown as text.

## Gaps and estimates

The estimates are working days and are rough.

1. The tour page `web/tour/parent-consent.html` (line 281) pre-ticks every purpose except mandatory and child-restricted ones. Make them unticked, and update the Sunrise Books demo notes to match. About 0.5 day.
2. The withdrawal impact in `web/rights/dashboard.html` (`confirmWithdrawal`) uses a browser `confirm()` with English-only text. Failures use `alert()`. Replace both with a dialog that announces the impact with `aria-live`, in the person's language. 1 to 2 days.
3. Toggles have only `aria-label`. Add a visible, associated `<label>`, and group purposes in `fieldset` and `legend`. This covers the portal, the widget centre and the demo pages. 1 to 2 days.
4. The portal's preference centre does not show recipients, retention or legal basis, though the policy holds them. The widget keeps them under "Details", which is collapsed. Show them in the portal, and decide whether the widget should open them by default. 1 to 2 days.
5. A required purpose shows as a disabled toggle. Mark it with an asterisk and `aria-required="true"`. Portal and widget. About 0.5 day.
6. Check that the widget's saved message and the portal's status and error messages are announced (`aria-live` or `role="status"`). About 0.5 day.
7. Test 200% zoom and keyboard-only use on the portal, the widget and the tour pages. Fix what fails. 1 to 2 days.

Total for items 1 to 7: about 6 to 10 days.

## Optional

- Declaration gate. A "I confirm these details are correct" tick that keeps Submit disabled on the correction request and nomination forms. 1 to 2 days.
- Sharing history. A per-person list of who their data went to. The CMS does not record this today, so it is a new feature. Left out for now.
- An automated accessibility run (axe or Lighthouse) over the widget and portal. About 1 day.
- A short guide for policy writers on plain-language purposes. About 1 day.
- Using the UX4G components and styling. The page does not require it. A separate job of about 1 to 2 weeks.

With the optional items except the last two, the total is about 8 to 13 days.

## Suggested order

1. Items 1 and 2. They are the clearest misses.
2. Items 3, 5 and 6 together, since they touch the same markup.
3. Item 4.
4. Item 7, then the optional items.
5. Read the three Storybook pages before item 3, so the markup matches theirs.

## Notes

- Add a regression test case for each fixed item to `tests/regression-test-cases.md`.
- Run `LifecycleSanityDbTest` after any change to Java code. These changes are mostly in `web/`.
- The console pages for DPOs and operators are out of scope. The pattern is about the screens people use to give and withdraw consent.
