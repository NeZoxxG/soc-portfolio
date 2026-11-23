# 🎣 TryHackMe SOC Simulator: Phishing (01)

![platform](https://img.shields.io/badge/platform-TryHackMe%20SOC%20Simulator-212C42?style=flat-square&logo=tryhackme&logoColor=white)
![SIEM](https://img.shields.io/badge/SIEM-Elastic-005571?style=flat-square&logo=elastic&logoColor=white)

Training scenario where I work an alert queue as an L1 SOC analyst for the fictional company TheTryDaily. Each alert is investigated in Kibana and closed with a case report.

**Log sources:** `email`, `firewall` · **Threat intel:** TryDetectThis, VirusTotal

## Alerts

| Alert | Rule | Severity | Verdict | Escalation | Write-up |
|---|---|---|---|---|---|
| 8816 | Access to Blacklisted External URL Blocked by Firewall | 🟠 High | 🔴 True Positive | No | [EN](alert-8816-en.md) · [RU](alert-8816-ru.md) |
