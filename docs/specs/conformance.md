# TSI DPDP CMS - DPDP Responsibility and Conformance Matrix

This document sets out who is responsible for each requirement, the CMS or the organisation using it, and how TSI DPDP CMS supports the Digital Personal Data Protection Act, 2023 and the Digital Personal Data Protection Rules, 2025. It is written for readers who are not engineers.

It is written against release v0.7. It is not legal advice and not a certificate. Software alone does not make an organisation compliant.

## Sources and dates

- The Act: Digital Personal Data Protection Act, 2023 (22 of 2023).
- The Rules: G.S.R. 846(E), dated 13 November 2025.
- Rule 4 comes into force one year after publication. Rules 3, 5 to 16, 22 and 23 come into force eighteen months after publication.
- The Act comes into force on dates the Central Government notifies. Counsel should confirm which provisions apply and from when.

## Who is who

| Term | Meaning |
|---|---|
| Person | The individual whose data is processed. The Act says Data Principal. |
| Organisation | The business or body that decides why data is processed. The Act says Data Fiduciary. |
| Processor | A supplier that processes data for the organisation. |
| DPO | Data Protection Officer, or whoever does that job in the organisation. |
| Board | The Data Protection Board of India. |
| App | Any system connected to the CMS: a website, mobile app, walk-in desk or processor's system. |
| Purpose | One reason for using data, such as delivering an order or sending offers. |
| Notice | What the person is shown before choosing: the data, the purposes and their rights. |
| Record of processing (RoPA) | The organisation's register of what data it uses and why. |

## How the system works

1. The DPO writes the notice. It lists each purpose, the data it uses, why it is allowed and how long it is kept.
2. The DPO reviews and approves the record of processing. The notice then goes live.
3. The person sees the notice on a website, app or desk, and chooses yes or no for each optional purpose.
4. The CMS keeps a record of each choice.
5. Before using data, a connected system asks the CMS whether it may.
6. The person can withdraw, ask for their data, correct it, erase it, complain or name a nominee.
7. When data must be erased, the CMS asks each system that holds it to erase it, and tracks the replies.
8. Actions are written to a log that cannot be edited.

The CMS does not send emails or text messages itself. It passes each message to the organisation's own system, which delivers it.

## Format followed

This document follows the responsibility matrix used in established assurance schemes.

| Scheme | Practice followed here |
|---|---|
| PCI DSS v4.0, requirements 12.8.5 and 12.9.2 | For each requirement, record whether the provider, the customer or both are responsible. |
| FedRAMP Customer Responsibility Matrix | Record implementation status separately from responsibility, and describe the customer's part. |
| SOC 2 complementary user entity controls | State what the customer must do for the provider's controls to work. |

Only the format is borrowed. This document does not claim compliance with PCI DSS, FedRAMP or SOC 2, and covers none of their requirements.

A platform provider that hosts the CMS for others takes on duties of its own, such as running and securing it. Those are not split out here.

## How to read the tables

| Responsibility | Meaning |
|---|---|
| CMS | The software meets it. The organisation has no specific task for this row. |
| Shared | The software does one part and the organisation another. Both are needed. |
| Organisation | The organisation must meet it. The software does not do it for them. |
| Not applicable | It falls on neither, for this product. |

| CMS status | Meaning |
|---|---|
| Implemented | The CMS does its part. |
| Partially implemented | The CMS could do more of its part. The row says what is missing. |
| Deferred | Not built. The CMS could do it, and it may be added later. Until then the organisation does it. |
| Not applicable | The CMS has no part to implement, or is not meant to. |

CMS status rates the software only. "Implemented" does not mean the organisation has done its part. The duties listed are not a complete list.

## Permission to use data

| ID | What the law asks | Responsibility | What the CMS does | What the organisation must do | CMS status |
|---|---|---|---|---|---|
| CN-01 | Use data only with consent or for a use the law allows (s.4) | Shared | The DPO marks each purpose as consent, legitimate use or legal obligation. A notice with an unmarked purpose is refused. A purpose not based on consent is shown for information, with no yes or no. | Mark the legal basis of each purpose. | Implemented |
| CN-02 | Consent must be a clear action by the person (s.6(1)) | Shared | Each choice is recorded as a definite yes or no. On the CMS's own website banner, optional boxes start unticked. | Do not tick boxes in advance on its own screens. | Implemented |
| CN-03 | Consent is for a specific purpose only (s.6(1)) | CMS | The person chooses purpose by purpose. A yes for one does not cover another. A system can be limited to its own purposes, and then it can neither see nor record the others. |  | Implemented |
| CN-04 | Withdrawing must be as easy as giving consent (s.6(4)) | Shared | On a website, a settings control reopens the choices and the person switches a purpose off and saves. Other systems withdraw with a single request. Before withdrawing, the person can be shown what it will mean. | Make withdrawal just as easy on its own screens. | Implemented |
| CN-05 | Processing stops after withdrawal (s.6(6)) | Shared | The next time a system asks for permission, the answer is no. The CMS also asks the systems and processors holding the data to erase it. | Stop its own processing when the CMS says no. | Implemented |
| CN-06 | Be able to prove notice was given and consent obtained (s.6(10)) | CMS | Each record shows the notice version, how and when the choice was made, and the earlier record it replaced. A change adds a new record. Old ones cannot be edited. |  | Implemented |
| CN-07 | Uses allowed without consent (s.7) | Shared | For each such purpose, the DPO names the legal clause and the reason. These can be listed and exported as a register. | Decide which legal clause applies. | Implemented |
| CN-08 | Consent Managers (s.6(7) to s.6(9), r.4) | Not applicable | A Consent Manager is a separate body registered with the Board. This CMS is not one. |  | Not applicable |

## The notice

| ID | What the law asks | Responsibility | What the CMS does | What the organisation must do | CMS status |
|---|---|---|---|---|---|
| NT-01 | The notice can be understood on its own (r.3(a)) | Organisation | The notice is a separate document from the terms of service, with its own versions. | Write the words and decide where they appear. | Not applicable |
| NT-02 | List the data, the purposes, and the goods or services they support (s.5(1), r.3(b)) | Shared | Each purpose must have a description and name the kinds of data it uses. | Describe the goods and services in the purpose text. | Implemented |
| NT-03 | Say how to withdraw, use rights and complain to the Board (s.5(1), r.3(c)) | Shared | The DPO cannot send a notice for approval until these are filled in, in every language of the notice. | Write accurate wording and links. | Implemented |
| NT-04 | Give a contact person (s.6(3)) | Shared | The DPO cannot send a notice for approval without the contact, in every language of the notice. | Keep the contact up to date. | Implemented |
| NT-05 | Offer the notice in English or any Eighth Schedule language (s.5(3), s.6(3)) | Shared | The DPO writes the notice in several languages and the person reads it in theirs. English and all 22 languages can be used. Ready-made alerts exist in English and 7 languages. They are not the notice. | Provide the translations. | Implemented |
| NT-06 | Send a notice to people who consented before the Act (s.5(2)) | Shared | The DPO loads these consents from a file. The file is checked first. Each person is recorded as having consented earlier, with the original date, and is sent the notice. Anyone the CMS already holds is skipped. | Prepare the file, mark the children in it, deliver the notices, and load only consents given before the Act applied. | Implemented |

## Children and people with a lawful guardian

| ID | What the law asks | Responsibility | What the CMS does | What the organisation must do | CMS status |
|---|---|---|---|---|---|
| CH-01 | Get a parent's verified consent before using a child's data (s.9(1), r.10) | Shared | A child's choice can be saved, but the CMS answers no to any use of the data until the parent is verified. | Ask for the person's age, and tell the CMS who is a child. | Implemented |
| CH-02 | Check that the parent is an identifiable adult (r.10(1)) | Shared | The CMS records which method was used to check the parent, with a reference number. | Check the parent's identity and age. | Implemented |
| CH-03 | No processing that could harm a child (s.9(2)) | Organisation | Nothing. This is a judgement about each purpose. | Do not use a child's data in a harmful way. | Not applicable |
| CH-04 | No tracking, behaviour monitoring or targeted ads for children (s.9(3)) | Shared | The CMS refuses a child's yes for a purpose marked as not for children, even with a parent's approval, and records the refusal. | Mark the purposes that track, monitor or target children. | Implemented |
| CH-05 | Exemptions, for example for schools and healthcare (s.9(4), r.12) | Organisation | The CMS does not apply them. A marked purpose is refused for every child. | Decide whether an exemption applies. The CMS cannot apply it. | Deferred |
| CH-06 | A person with a disability who has a lawful guardian (s.9(1), r.11) | Shared | The CMS records who appointed the guardian and the order. Only the guardian's consent then counts. The DPO can end the arrangement. | Check that the appointment is genuine. | Implemented |

## Erasing and keeping data

| ID | What the law asks | Responsibility | What the CMS does | What the organisation must do | CMS status |
|---|---|---|---|---|---|
| ER-01 | Erase data when consent is withdrawn or the purpose ends (s.8(7)) | Shared | The CMS creates an erasure task when a person withdraws or asks for erasure, when a purpose is closed, or when its keeping period ends. | Set the keeping period for each purpose. | Implemented |
| ER-02 | Make processors erase too (s.8(7)(b)) | Shared | Each processor gets its own task, and only it can mark it done. The CMS keeps who confirmed it. Late tasks can be flagged to the DPO. | Make sure processors really erase. The CMS cannot check this. | Implemented |
| ER-03 | Keep data where another law requires it (s.8(7), s.12(3)) | Shared | The DPO can place a legal hold with a reason and an end date. Erasure waits, then resumes. A processor can report that it must keep data. | Decide when the law requires data to be kept. | Implemented |
| ER-04 | Erase after long inactivity, for large e-commerce, gaming and social media businesses (s.8(8), r.8(1)) | Organisation | Keeping periods run for each purpose, not from the person's last activity. Only anonymous website visitors can be removed for inactivity. Applies only to very large e-commerce, gaming and social media businesses. Nothing falls due before November 2028. | If it is such a business, erase inactive users' data itself. | Deferred |
| ER-05 | Warn the person 48 hours before that erasure (r.8(2)) | Organisation | There is no warning for inactivity. A reminder is sent 5 days before a keeping period ends. | If it is such a business, send the warning itself. | Deferred |
| ER-06 | Keep processing logs for at least one year (r.8(3), r.6(1)(e)) | Shared | The CMS does not delete its activity log or consent records. | Keep logs for a year in its own and its processors' systems. | Implemented |
| ER-07 | Erasure on request also applies to what the CMS holds (s.12(3)) | CMS | The CMS clears the person's written complaints and requests, attachments, access summaries, nominee details and guardian proof, unless a legal hold applies. A customer number stays, as evidence that consent was handled properly. |  | Implemented |

## The person's rights

| ID | What the law asks | Responsibility | What the CMS does | What the organisation must do | CMS status |
|---|---|---|---|---|---|
| RT-01 | Publish how to use these rights (r.14(1)) | Shared | The notice carries the link and the means. | Say which details are needed to identify a person. | Implemented |
| RT-02 | Give a summary of the data, its use and who it was shared with (s.11) | Shared | The person makes a request and gets a reference number. The CMS drafts the summary from the consent records and the RoPA: each purpose, the legal basis, the person's choice, the kinds of data, how long they are kept and who receives them. The DPO checks it and marks the request fulfilled. The person reads and downloads it in My Rights. | Check the draft, add what the CMS does not know, and keep the RoPA complete. | Implemented |
| RT-03 | Correct, complete or update data (s.12(2)) | Shared | The request is assigned, tracked and closed with a note of what was done. | Change the data in its own systems. | Implemented |
| RT-04 | Erase data on request (s.12(3)) | Shared | Consent ends at once and erasure tasks are created. This includes data the person gave voluntarily. | Erase the data in its own systems when asked by the CMS. | Implemented |
| RT-05 | An easy way to complain (s.8(10), s.13(1)) | Shared | The person files a complaint, with up to five attachments, and gets a reference number. It goes to the DPO, who can assign or escalate it. The person can give feedback on the outcome. | Look into each complaint and resolve it. | Implemented |
| RT-06 | Answer complaints within a published period of no more than 90 days (s.13(2), r.14(3)) | Shared | Each complaint is given a due date 30 days ahead. | Publish its response period. | Implemented |
| RT-07 | Name someone to act after death or incapacity (s.14, r.14(4)) | Shared | The person adds or removes nominees. Contact details are stored encrypted and shown partly hidden to staff. | Check whether a nominee may act. | Implemented |
| RT-08 | Give the contact in every reply about rights (s.8(9), r.9) | Shared | The CMS's replies to complaints and requests include the DPO's contact. | Add the contact to its own letters and website. | Implemented |

## Security

| ID | What the law asks | Responsibility | What the CMS does | What the organisation must do | CMS status |
|---|---|---|---|---|---|
| SC-01 | Protect data with encryption, masking or substitute codes (r.6(1)(a)) | Shared | Systems can identify people by a customer number, not an email or phone number. Nominee details and other sensitive fields are encrypted. Passwords are stored only in scrambled form. | Send customer numbers, and set up encryption of disks and connections at installation. | Implemented |
| SC-02 | Control who has access (r.6(1)(b)) | Shared | Each user has a role that limits what they can do. One organisation cannot see another's records. Senior users sign in with a second code on live systems. | Give each person the right role, and remove those who leave. | Implemented |
| SC-03 | Keep logs and watch for unauthorised access (r.6(1)(c)) | Shared | Actions and refusals go into a log where each entry is locked to the one before, so tampering shows. The log is checked daily. Repeated failed sign-ins raise an alert. Opening a person's records, by a user or a connected system, is logged with who, when and the customer number. A list counts as one entry. People viewing their own data are not logged. | Review the alerts and logs, including who viewed what. | Implemented |
| SC-04 | Backups so work can continue (r.6(1)(d)) | Shared | Backup and restore tools are provided, with a practice restore. | Schedule and test the backups. | Implemented |
| SC-05 | A contract with each processor (s.8(2), r.6(1)(f)) | Organisation | Nothing. This is a legal agreement. | Sign a contract with security terms with each processor. | Not applicable |

## Data breach

| ID | What the law asks | Responsibility | What the CMS does | What the organisation must do | CMS status |
|---|---|---|---|---|---|
| BR-01 | Tell each affected person without delay (s.8(6), r.7(1)) | Shared | The DPO records the breach and picks who is affected, on screen or from a file. A message goes to each, and a countdown tracks the deadline. Anonymous website visitors cannot be messaged. | Record the breach promptly. | Implemented |
| BR-02 | Say what happened, the likely effects, what is being done, how to stay safe and whom to contact (r.7(1)) | Shared | The DPO must fill in what happened, the likely effects, the measures and the safety steps, and reads the message before it goes. Each affected person's message carries these, with the contact from the notice. The text goes out as typed. | Write these points clearly, in the languages people need, and deliver the message. | Implemented |
| BR-03 | Tell the Board at once, with details within 72 hours (r.7(2)) | Shared | A 72-hour countdown starts from when the breach was detected. The DPO is warned near the deadline. The Board reference is recorded in the CMS, and a late report is marked. | Send the report to the Board. | Implemented |
| BR-04 | What the detailed report must contain (r.7(2)(b)) | Shared | The DPO records where it happened, the likely impact, the cause, findings on who caused it, the measures and how it will be prevented. Two PDF reports carry these and the number of people told. Anything empty shows as not yet recorded. | Complete the details and send the reports to the Board. | Implemented |

## Other duties

| ID | What the law asks | Responsibility | What the CMS does | What the organisation must do | CMS status |
|---|---|---|---|---|---|
| OT-01 | Keep data complete and accurate (s.8(3)) | Organisation | Nothing. This is checked where the data is held. | Keep its data complete and accurate. | Not applicable |
| OT-02 | Extra duties for Significant Data Fiduciaries (s.10, r.13) | Organisation | Nothing. | Appoint a DPO and auditor, and carry out the yearly assessment and audit. | Not applicable |
| OT-03 | Limits on sending data outside India (s.16, r.13(4), r.15) | Organisation | The notice can name the country and the safeguard. The CMS does not block transfers. | Follow any government limits on transfers. | Not applicable |

Exemptions under s.17 and r.16, State processing under r.5, and the Board's own procedure are outside this document.

## Checking these statements

Engineers can check the software's behaviour with its automated tests. See [Tests](../../tests/README.md). The tests cover only some of the CMS's part, and none of the organisation's. The organisation's duties need evidence that a person reviews.

## Keeping this document current

- A change to behaviour in a row updates the row in the same change.
- A row moves to Implemented only when the CMS does all of its own part.
- Check the Rules and notifications for amendments before each release.
