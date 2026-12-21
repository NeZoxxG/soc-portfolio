# Alert 1000: Suspicious email from external domain

![platform](https://img.shields.io/badge/platform-TryHackMe%20SOC%20Simulator-212C42?style=for-the-badge)
![severity](https://img.shields.io/badge/severity-Low-2EA44F?style=for-the-badge)
![verdict](https://img.shields.io/badge/verdict-True%20Positive-D73A49?style=for-the-badge)
![escalation](https://img.shields.io/badge/escalation-No-2EA44F?style=for-the-badge)
![MITRE](https://img.shields.io/badge/MITRE-T1598-6F42C1?style=for-the-badge)

🇬🇧 English · [🇷🇺 Русский](alert-1000-ru.md)

---

> **Summary.** The shared support mailbox `support@tryhatme.com` received an email from an external sender with a `.me` domain. It claimed that an unknown billionaire relative had left an inheritance and asked the recipient to send banking details immediately. The email had no links and no attachments, no other emails came from this address, and nobody replied. The alert was closed as True Positive without escalation.

## Contents

- [Step 1. Alert assignment](#step-1-alert-assignment)
- [Step 2. Alert triage](#step-2-alert-triage)
- [Step 3. Sender and recipient](#step-3-sender-and-recipient)
- [Step 4. Email content](#step-4-email-content)
- [Step 5. Scope and reply](#step-5-scope-and-reply)
- [Step 6. Case report](#step-6-case-report)
- [Timeline](#timeline)
- [Indicators of compromise](#indicators-of-compromise)
- [Lessons learned](#lessons-learned)

---

## Step 1. Alert assignment

> **Task:** take ownership of the alert so nobody else works on it at the same time.

There were six alerts in the queue, all of them Low. I assigned the earliest one to myself: **1000**.

![Alert queue: all Low](screenshots/1000-01-alert-queue.png)

*Fig. 1. Alert queue: all Low*

![Alert assigned to me](screenshots/1000-02-assigned.png)

*Fig. 2. Alert assigned to me*

## Step 2. Alert triage

> **Task:** read the alert and understand what triggered it.

The alert fired on an email from an external sender with an unusual top-level domain. The description includes a note from the SOC Lead: the detection rule still needs fine-tuning.

![Alert details](screenshots/1000-03-alert-details.png)

*Fig. 3. Alert details*

| Field | Value |
|---|---|
| Time | 12/21/2026, 13:05:40 |
| Sender | `eileen[@]trendymillineryco[.]me` |
| Recipient | support@tryhatme.com |
| Subject | Inheritance Alert: Unknown Billionaire Relative Left You Their Hat Fortunes |
| Attachment | None |
| Direction | inbound |

## Step 3. Sender and recipient

> **Task:** find out who sent the email and who received it.

The sender domain looked strange, so I checked its mail records (SPF, DMARC, DKIM) with an online service. `trendymillineryco.me` has no MX, SPF, DMARC or DKIM records, so I could not collect any information about the sender.

![The sender domain has no mail records](screenshots/1000-04-sender-domain-check.png)

*Fig. 4. The sender domain has no mail records*

At first I also checked the recipient domain: `tryhatme.com` has a valid SPF record.

![Recipient domain check](screenshots/1000-05-recipient-domain-check.png)

*Fig. 5. Recipient domain check*

Then the employee directory showed that `tryhatme.com` is our own domain, and `support@` is a shared support mailbox, not a specific employee. There was no point in checking the recipient.

![Employee directory: everyone is on tryhatme.com](screenshots/1000-06-employee-directory.png)

*Fig. 6. Employee directory: everyone is on tryhatme.com*

## Step 4. Email content

> **Task:** understand what the sender wants.

> A long lost billionaire relative has left you their secret hat empire To claim your inheritance send us your banking details immediately

This is a scam email that tries to collect data from the victim. Red flags:

- an unknown external sender with an unusual `.me` domain;
- a story about an unexpected inheritance from an unknown relative;
- a request for banking details;
- urgency: "immediately".

The email has no links and no attachments. The attacker only needs a reply with the banking details.

## Step 5. Scope and reply

> **Task:** check whether other employees received the same email and whether anyone replied.

First I searched the email logs for all emails from this sender:

```kql
sender : "eileen@trendymillineryco.me"
```

No other emails came from this address.

Then I checked the outbound emails from the support mailbox:

```kql
sender : "support@tryhatme.com"
```

![Outbound emails from support@tryhatme.com](screenshots/1000-07-elk-support-outbound.png)

*Fig. 7. Outbound emails from support@tryhatme.com*

There is no reply: no `RE:` to this subject and no email with banking details.

I found one email sent to the same domain: at 13:09:46 `support@` sent an email to `lucie@trendymillineryco.me` with the subject "Get Your Degree Online in Hat Design Not Accredited". I consider it unrelated to the phishing email: the subject is different, it is not a reply, and it has no banking details. In general, `support@` sends emails that look like spam, and this should be checked separately.

![Outbound email to the same domain](screenshots/1000-08-elk-outbound-same-domain.png)

*Fig. 8. Outbound email to the same domain*

## Step 6. Case report

> **Task:** classify the alert, decide on escalation and document the results.

**Verdict: True Positive.** The email is a scam: an unknown external sender asks for banking details.

**Escalation: not required.** The email has no links or attachments, there are no other recipients, and nobody replied.

**MITRE ATT&CK**

| Tactic | Technique |
|---|---|
| TA0043 Reconnaissance | [T1598 Phishing for Information](https://attack.mitre.org/techniques/T1598/) |

The technique fits the case: the email has no malicious code, and the attacker tries to get information from the victim.

![MITRE ATT&CK T1598](screenshots/1000-09-mitre-t1598.png)

*Fig. 9. T1598 Phishing for Information on the MITRE ATT&CK website*

**Recommendations**

1. Block the sender `eileen@trendymillineryco.me` and the domain `trendymillineryco.me` on the email gateway.
2. Delete the email from the `support@tryhatme.com` mailbox.
3. Separately review the outbound activity of `support@tryhatme.com`: the logs contain spam-like emails (not related to this alert).

---

## Timeline

| Time | Source | Event |
|---|---|---|
| 13:05:40 | email | Email from eileen@trendymillineryco.me delivered to support@tryhatme.com |
| 13:07 | SIEM | Alert 1000 triggered |
| 13:09:46 | email | support@ sent an email to lucie@trendymillineryco.me (not related to the incident) |

Times are taken from the alert queue. Kibana shows the same events three hours later because it converts time to the browser's time zone.

## Indicators of compromise

| Type | Value | Context |
|---|---|---|
| Email | `eileen[@]trendymillineryco[.]me` | Sender of the scam email |
| Domain | `trendymillineryco[.]me` | Sender domain |
| Subject | Inheritance Alert: Unknown Billionaire Relative Left You Their Hat Fortunes | Email subject |

## Lessons learned

After the investigation and the write-up, I reviewed my analysis with an AI assistant. It pointed out the mistakes listed below.

- Checking SPF, DMARC and DKIM with online services gives almost nothing in the simulator because the domains are made up. In real work these checks are read from the email headers (`Authentication-Results`).
- An email alert does not need the host IP: scope and replies are checked in the email logs by sender and recipient.
- A delivered email is not a reason to escalate on its own. Escalation is needed when there are signs that the attack worked: a reply, a clicked link, an opened attachment.
- The SOC Lead's note about fine-tuning the rule is about detection tuning, not about the decision on this alert.
