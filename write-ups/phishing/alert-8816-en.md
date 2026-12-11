# Alert 8816: Access to Blacklisted External URL Blocked by Firewall

![platform](https://img.shields.io/badge/platform-TryHackMe%20SOC%20Simulator-212C42?style=for-the-badge)
![severity](https://img.shields.io/badge/severity-High-F39C12?style=for-the-badge)
![verdict](https://img.shields.io/badge/verdict-True%20Positive-D73A49?style=for-the-badge)
![escalation](https://img.shields.io/badge/escalation-No-2EA44F?style=for-the-badge)
![MITRE](https://img.shields.io/badge/MITRE-T1566.002-6F42C1?style=for-the-badge)

🇬🇧 English · [🇷🇺 Русский](alert-8816-ru.md)

---

> **Summary.** An HR employee received a phishing email posing as an Amazon delivery notice and clicked a shortened bit.ly link about a minute later. The firewall blocked the connection because the URL was on the blocklist. No other host contacted the URL and the host showed no further suspicious activity, so I closed the alert as a True Positive without escalation.

## Contents

- [Playbook](#playbook)
- [Step 1. Assign alert](#step-1-assign-alert)
- [Step 2. Alert triage](#step-2-alert-triage)
- [Step 3. Review network connection details](#step-3-review-network-connection-details)
- [Step 4. Assess reputation of the domain or IP](#step-4-assess-reputation-of-the-domain-or-ip)
- [Step 5. Correlate with internal activity](#step-5-correlate-with-internal-activity)
- [Step 6. Case reporting](#step-6-case-reporting)
- [Timeline](#timeline)
- [Indicators of compromise](#indicators-of-compromise)
- [Lessons learned](#lessons-learned)

## Playbook

For this investigation I used the playbook attached to the alert: **Suspicious Outbound Connection**.

![The playbook in the simulator](screenshots/8816-04-playbook.png)

*Fig. 1. The playbook in the simulator*

---

## Step 1. Assign alert

> **Playbook task:** take ownership of the alert so that no one else works on it at the same time.

I went through the alert queue and picked the alert with the highest severity: **8816**, High, type Firewall. The others in the queue were Medium phishing alerts. I assigned it to myself.

![Alert queue: 8816 is the only High alert](screenshots/8816-01-alert-queue.png)

*Fig. 2. Alert queue: 8816 is the only High alert*

![Alert assigned to me](screenshots/8816-03-assigned.png)

*Fig. 3. Alert assigned to me*

## Step 2. Alert triage

> **Playbook task:** read the alert and understand what triggered it.

The alert fired when a user tried to open an external URL listed in the organization's blocklist or threat intelligence feeds. The firewall blocked the outbound request. The description notes that the blocklist covers only known threats.

![Alert details](screenshots/8816-02-alert-details.png)

*Fig. 4. Alert details*

| Field | Value |
|---|---|
| Timestamp | 2026-11-23 10:45:39 |
| Action | `blocked` |
| Rule | Blocked Websites |
| Source | `10.20.2.17:34257` |
| Destination | `67.199.248.11:80` (TCP) |
| URL | `hxxp://bit[.]ly/3sHkX3da12340` |
| Application | web-browsing |

## Step 3. Review network connection details

> **Playbook task:** find out who made the connection, where it went and how it ended.

I looked up the source IP in the employee directory:

| Name | Department | Email | Host | IP |
|---|---|---|---|---|
| Hannah Harris | Human Resources | h.harris@thetrydaily.thm | win-3457 | 10.20.2.17 |

![The host belongs to Hannah Harris (HR)](screenshots/8816-05-employee-directory.png)

*Fig. 5. The host belongs to Hannah Harris (HR)*

Then I found the blocked connection in Kibana:

```kql
datasource : "firewall" and Action : "blocked" and SourceIP : "10.20.2.17"
```

The query returned one document, the same connection as in the alert.

![Blocked connection in the firewall logs](screenshots/8816-06-elk-firewall-blocked.png)

*Fig. 6. Blocked connection in the firewall logs*

## Step 4. Assess reputation of the domain or IP

> **Playbook task:** check whether the destination is known to be malicious.

| Source | Result |
|---|---|
| TryDetectThis | `MALICIOUS` |
| VirusTotal | 2/93: Fortinet and Gridinsoft flag it as Phishing, AILabs marks it as Suspicious, the rest report it clean |

![TryDetectThis rates the URL as malicious](screenshots/8816-07-trydetectthis.png)

*Fig. 7. TryDetectThis rates the URL as malicious*

![VirusTotal: 2 of 93 vendors flag the URL as phishing](screenshots/8816-08-virustotal.png)

*Fig. 8. VirusTotal: 2 of 93 vendors flag the URL as phishing*

The link goes through the bit.ly shortener, so the final destination is hidden. The destination IP `67.199.248.11` belongs to bit.ly itself, not to the phishing site. Blocking it would cut off the whole service, so I did not treat it as an indicator.

## Step 5. Correlate with internal activity

> **Playbook task:** put the event in context. What happened before and after, did other hosts touch the same indicator, and do other log sources explain it.

### Host activity

All firewall events from the host for the week:

```kql
SourceIP : "10.20.2.17"
```

Two events: an allowed Google search at 10:43:17 and the blocked bit.ly connection. Nothing after the block.

![Only two firewall events from the host](screenshots/8816-09-elk-host-activity.png)

*Fig. 9. Only two firewall events from the host*

### Scope

Field statistics for `URL` show the bit.ly link only once across all logs. No other host tried to reach it.

![The malicious URL appears in the logs once](screenshots/8816-10-elk-url-stats.png)

*Fig. 10. The malicious URL appears in the logs once*

### Source of the link

The `SourceIP` field exists only in firewall logs, so the host query could not show emails. I searched the email logs by the user's address:

```kql
recipient : "h.harris@thetrydaily.thm"
```

![Phishing email with the same bit.ly link](screenshots/8816-11-elk-phishing-email.png)

*Fig. 11. Phishing email with the same bit.ly link*

| Field | Value |
|---|---|
| Timestamp | 2026-11-23 10:44:25 |
| Sender | `urgents[@]amazon[.]biz` ("Amazon Delivery") |
| Recipient | h.harris@thetrydaily.thm |
| Subject | Your Amazon Package Couldn't Be Delivered – Action Required |
| Attachment | None |
| Link | `hxxp://bit[.]ly/3sHkX3da12340` |

The email says a package could not be delivered and asks the reader to confirm shipping details through the link within 48 hours. Signs of phishing:

- the sender claims to be Amazon but writes from `amazon.biz`, which is not an Amazon domain;
- the greeting is a generic "Dear Customer";
- the 48-hour deadline pushes the reader to act quickly;
- the real URL is hidden behind a shortener.

The connection attempt came about 1 minute 14 seconds after the email arrived and used exactly the same URL, so the user clicked the link in the email.

## Step 6. Case reporting

> **Playbook task:** classify the alert, decide on escalation and document the findings.

**Verdict: True Positive.** The user received a phishing email and tried to open its malicious link.

**Escalation: not required.** The firewall blocked the connection, no other host accessed the URL, and the host shows no further suspicious activity.

**MITRE ATT&CK**

| Tactic | Technique |
|---|---|
| TA0001 Initial Access | [T1566.002 Phishing: Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/) |

The technique fits the case: the attacker delivered a malicious link in an email that impersonated a trusted sender, and the user had to click it.

![MITRE ATT&CK T1566.002](screenshots/8816-13-mitre-t1566-002.png)

*Fig. 12. T1566.002 Phishing: Spearphishing Link on the MITRE ATT&CK site*

**Recommended remediation**

1. Block the sender `urgents@amazon.biz` and the domain `amazon.biz` on the email gateway.
2. Keep the full bit.ly URL on the blocklist instead of the bit.ly IP.
3. Remove the phishing email from the user's mailbox and search for similar emails to other employees.
4. Remind the user how to recognize phishing, especially fake delivery notices and shortened links.

![Alert closed as True Positive](screenshots/8816-12-alert-closed.png)

*Fig. 13. Alert closed as True Positive*

---

## Timeline

| Time | Source | Event |
|---|---|---|
| 10:43:17 | firewall | Allowed Google search from 10.20.2.17 (unrelated) |
| 10:44:25 | email | Phishing email from urgents@amazon.biz delivered to h.harris@thetrydaily.thm |
| 10:45:39 | firewall | Connection from 10.20.2.17 to the bit.ly link blocked |

Times are as shown in the alert queue. Kibana displays the same events three hours later because it converts them to the browser's time zone.

## Indicators of compromise

| Type | Value | Context |
|---|---|---|
| URL | `hxxp://bit[.]ly/3sHkX3da12340` | Link in the phishing email, blocked by the firewall |
| Email | `urgents[@]amazon[.]biz` | Sender of the phishing email |
| Domain | `amazon[.]biz` | Sender domain impersonating Amazon |

## Lessons learned

- My first guess was that the user reached the link from the Google search two minutes earlier. The email logs disproved it: the link came from an email delivered a minute before the click.
- A query on `SourceIP` only returns logs that have that field. Here that meant firewall logs only, and the email behind the alert stayed invisible until I searched by the user's email address.
- Field statistics in Kibana show only the top 10 values. A value missing from the top 10 may still be in the data, so a direct query is the only proof.
- TryDetectThis checks URLs and IPs. Running an email address through it returned "clean", which says nothing about the sender.
