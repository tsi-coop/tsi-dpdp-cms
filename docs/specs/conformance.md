# TSI DPDP CMS - DPDP Conformance Matrix

Use this table to check how the CMS supports the DPDP Act, 2023 and Rules, 2025. Each row shows:

- what the law asks
- what the CMS does
- what your organisation still has to do

Deferred means the CMS does not do it yet.

## Permission to use data

| ID | What the law asks | Responsibility | What the CMS does | What the organisation must do | CMS status |
|---|---|---|---|---|---|
| CN-01 | Use data only with consent or for a use the law allows (s.4) | Shared | The DPO marks the basis of each purpose. A notice with an unmarked purpose is refused. | Mark the legal basis of each purpose. | Implemented |
| CN-02 | Consent must be a clear action by the person (s.6(1)) | Shared | Each choice is recorded as yes or no. Optional boxes on its website banner start unticked. | Do not tick boxes in advance on its own screens. | Implemented |
| CN-03 | Consent is for a specific purpose only (s.6(1)) | CMS | The person chooses purpose by purpose. A yes for one does not cover another. |  | Implemented |
| CN-04 | Withdrawing must be as easy as giving consent (s.6(4)) | Shared | The person can switch a purpose off at any time. Before that, they can see what it will mean. | Make withdrawal just as easy on its own screens. | Implemented |
| CN-05 | Processing stops after withdrawal (s.6(6)) | Shared | Checks answer no from then on. Systems holding the data are asked to erase it. | Stop its own processing when the CMS says no. | Implemented |
| CN-06 | Be able to prove notice was given and consent obtained (s.6(10)) | CMS | Each record shows the notice version, the time and the method. Records cannot be edited. |  | Implemented |
| CN-07 | Uses allowed without consent (s.7) | Shared | The DPO names the legal clause and reason. These can be exported as a register. | Decide which legal clause applies. | Implemented |
| CN-08 | Consent Managers (s.6(7) to s.6(9), r.4) | Not applicable | This CMS is not a Consent Manager. |  | Not applicable |

## The notice

| ID | What the law asks | Responsibility | What the CMS does | What the organisation must do | CMS status |
|---|---|---|---|---|---|
| NT-01 | The notice can be understood on its own (r.3(a)) | Organisation | The notice is kept apart from the terms of service, with its own versions. | Write the words and decide where they appear. | Not applicable |
| NT-02 | List the data, the purposes, and the goods or services they support (s.5(1), r.3(b)) | Shared | Each purpose must have a description and name the kinds of data it uses. | Describe the goods and services in the purpose text. | Implemented |
| NT-03 | Say how to withdraw, use rights and complain to the Board (s.5(1), r.3(c)) | Shared | The DPO cannot send a notice for approval until these are filled in, in every language of the notice. | Write accurate wording and links. | Implemented |
| NT-04 | Give a contact person (s.6(3)) | Shared | The DPO cannot send a notice for approval without the contact, in every language of the notice. | Keep the contact up to date. | Implemented |
| NT-05 | Offer the notice in English or any Eighth Schedule language (s.5(3), s.6(3)) | Shared | Notices can be written in English and all 22 languages. Ready-made alerts exist in English and 7. | Provide the translations. | Implemented |
| NT-06 | Send a notice to people who consented before the Act (s.5(2)) | Shared | The DPO loads earlier consents from a file. Each person is sent the notice. | Prepare the file, mark children, and deliver the notices. | Implemented |

## Children and people with a lawful guardian

| ID | What the law asks | Responsibility | What the CMS does | What the organisation must do | CMS status |
|---|---|---|---|---|---|
| CH-01 | Get a parent's verified consent before using a child's data (s.9(1), r.10) | Shared | A child's choice can be saved, but the CMS answers no to any use of the data until the parent is verified. | Ask for the person's age, and tell the CMS who is a child. | Implemented |
| CH-02 | Check that the parent is an identifiable adult (r.10(1)) | Shared | The CMS records which method was used to check the parent, with a reference number. | Check the parent's identity and age. | Implemented |
| CH-03 | No processing that could harm a child (s.9(2)) | Organisation | Nothing. This is a judgement about each purpose. | Do not use a child's data in a harmful way. | Not applicable |
| CH-04 | No tracking, behaviour monitoring or targeted ads for children (s.9(3)) | Shared | The CMS refuses a child's yes for a purpose marked as not for children, even with a parent's approval, and records the refusal. | Mark the purposes that track, monitor or target children. | Implemented |
| CH-05 | Exemptions, for example for schools and healthcare (s.9(4), r.12) | Organisation | The CMS does not apply them. A marked purpose is refused for every child. | Decide whether an exemption applies. The CMS cannot apply it. | Deferred |
| CH-06 | A person with a disability who has a lawful guardian (s.9(1), r.11) | Shared | Only the guardian's consent counts. The DPO can end the arrangement. | Check that the appointment is genuine. | Implemented |

## Erasing and keeping data

| ID | What the law asks | Responsibility | What the CMS does | What the organisation must do | CMS status |
|---|---|---|---|---|---|
| ER-01 | Erase data when consent is withdrawn or the purpose ends (s.8(7)) | Shared | The CMS creates an erasure task when a person withdraws or asks for erasure, when a purpose is closed, or when its keeping period ends. | Set the keeping period for each purpose. | Implemented |
| ER-02 | Make processors erase too (s.8(7)(b)) | Shared | Each processor gets its own task. Late tasks can be flagged. | Make sure processors really erase. The CMS cannot check this. | Implemented |
| ER-03 | Keep data where another law requires it (s.8(7), s.12(3)) | Shared | The DPO can place a legal hold with a reason and an end date. Erasure waits, then resumes. A processor can report that it must keep data. | Decide when the law requires data to be kept. | Implemented |
| ER-04 | Erase after long inactivity, for large e-commerce, gaming and social media businesses (s.8(8), r.8(1)) | Organisation | Not built. Only anonymous website visitors are removed for inactivity. Nothing falls due before November 2028. | If you are such a business, erase inactive users' data. | Deferred |
| ER-05 | Warn the person 48 hours before that erasure (r.8(2)) | Organisation | No inactivity warning. A reminder goes 5 days before a keeping period ends. | If you are such a business, send the warning. | Deferred |
| ER-06 | Keep processing logs for at least one year (r.8(3), r.6(1)(e)) | Shared | The CMS does not delete its activity log or consent records. | Keep logs for a year in its own and its processors' systems. | Implemented |
| ER-07 | Erasure on request also applies to what the CMS holds (s.12(3)) | CMS | Complaints, requests, attachments, nominees and guardian proof are cleared, unless on legal hold. The customer number stays. |  | Implemented |

## The person's rights

| ID | What the law asks | Responsibility | What the CMS does | What the organisation must do | CMS status |
|---|---|---|---|---|---|
| RT-01 | Publish how to use these rights (r.14(1)) | Shared | The notice carries the link and the means. | Say which details are needed to identify a person. | Implemented |
| RT-02 | Give a summary of the data, its use and who it was shared with (s.11) | Shared | The CMS drafts the summary. The DPO checks it. The person reads it in My Rights. | Check the draft and keep the RoPA complete. | Implemented |
| RT-03 | Correct, complete or update data (s.12(2)) | Shared | The request is assigned, tracked and closed with a note of what was done. | Change the data in its own systems. | Implemented |
| RT-04 | Erase data on request (s.12(3)) | Shared | Consent ends at once and erasure tasks are created. This includes data the person gave voluntarily. | Erase the data in its own systems when asked by the CMS. | Implemented |
| RT-05 | An easy way to complain (s.8(10), s.13(1)) | Shared | The person files a complaint and gets a reference number. The DPO handles it. | Look into each complaint and resolve it. | Implemented |
| RT-06 | Answer complaints within a published period of no more than 90 days (s.13(2), r.14(3)) | Shared | Each complaint is given a due date 30 days ahead. | Publish its response period. | Implemented |
| RT-07 | Name someone to act after death or incapacity (s.14, r.14(4)) | Shared | The person adds or removes nominees. Contact details are stored encrypted and shown partly hidden to staff. | Check whether a nominee may act. | Implemented |
| RT-08 | Give the contact in every reply about rights (s.8(9), r.9) | Shared | The CMS's replies to complaints and requests include the DPO's contact. | Add the contact to its own letters and website. | Implemented |

## Security

| ID | What the law asks | Responsibility | What the CMS does | What the organisation must do | CMS status |
|---|---|---|---|---|---|
| SC-01 | Protect data with encryption, masking or substitute codes (r.6(1)(a)) | Shared | A customer number can identify people. Sensitive fields are encrypted and passwords scrambled. | Send customer numbers. Encrypt disks and connections. | Implemented |
| SC-02 | Control who has access (r.6(1)(b)) | Shared | Each user has a role that limits what they can do. One organisation cannot see another's records. Senior users sign in with a second code on live systems. | Give each person the right role, and remove those who leave. | Implemented |
| SC-03 | Keep logs and watch for unauthorised access (r.6(1)(c)) | Shared | A tamper-evident log, checked daily. It records actions, refusals and who viewed a person's records. | Review the alerts and logs. | Implemented |
| SC-04 | Backups so work can continue (r.6(1)(d)) | Shared | Backup and restore tools are provided, with a practice restore. | Schedule and test the backups. | Implemented |
| SC-05 | A contract with each processor (s.8(2), r.6(1)(f)) | Organisation | Nothing. This is a legal agreement. | Sign a contract with security terms with each processor. | Not applicable |

## Data breach

| ID | What the law asks | Responsibility | What the CMS does | What the organisation must do | CMS status |
|---|---|---|---|---|---|
| BR-01 | Tell each affected person without delay (s.8(6), r.7(1)) | Shared | The DPO picks who is affected. Each gets a message. A countdown tracks the deadline. | Record the breach promptly. | Implemented |
| BR-02 | Say what happened, the likely effects, what is being done, how to stay safe and whom to contact (r.7(1)) | Shared | The DPO fills in these points and previews the message. The notice contact is added. | Write clearly, in the right languages, and deliver it. | Implemented |
| BR-03 | Tell the Board at once, with details within 72 hours (r.7(2)) | Shared | A 72-hour countdown starts from when the breach was detected. The DPO is warned near the deadline. The Board reference is recorded in the CMS, and a late report is marked. | Send the report to the Board. | Implemented |
| BR-04 | What the detailed report must contain (r.7(2)(b)) | Shared | The DPO records the cause, who caused it, prevention and more. Two PDF reports carry them. | Complete the details and send the reports to the Board. | Implemented |

## Other duties

| ID | What the law asks | Responsibility | What the CMS does | What the organisation must do | CMS status |
|---|---|---|---|---|---|
| OT-01 | Keep data complete and accurate (s.8(3)) | Organisation | Nothing. This is checked where the data is held. | Keep its data complete and accurate. | Not applicable |
| OT-02 | Extra duties for Significant Data Fiduciaries (s.10, r.13) | Organisation | Nothing. | Appoint a DPO and auditor, and carry out the yearly assessment and audit. | Not applicable |
| OT-03 | Limits on sending data outside India (s.16, r.13(4), r.15) | Organisation | The notice can name the country and the safeguard. The CMS does not block transfers. | Follow any government limits on transfers. | Not applicable |
