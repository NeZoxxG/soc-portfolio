# 🛡️ SOC Write-ups

![role](https://img.shields.io/badge/target%20role-SOC%20Analyst-0E75B6?style=flat-square)
![cases](https://img.shields.io/badge/cases-1-2EA44F?style=flat-square)
![languages](https://img.shields.io/badge/write--ups-EN%20%7C%20RU-6F42C1?style=flat-square)

Investigations of SOC alerts from training platforms. Every case follows the alert's playbook from triage to the case report and shows the queries, evidence, verdict and recommendations.

I'm a second-year information security student working toward a SOC analyst role.

## 📂 Cases

| # | Scenario | Alert | Verdict | MITRE | Write-up |
|:-:|---|---|---|---|---|
| 01 | THM SOC Sim: Phishing | 8816 Blacklisted URL blocked | 🔴 TP, no escalation | `T1566.002` | [EN](write-ups/thm-soc-phishing-01/alert-8816-en.md) · [RU](write-ups/thm-soc-phishing-01/alert-8816-ru.md) |

## 🧰 Tools

![Elastic](https://img.shields.io/badge/Elastic%20%2F%20Kibana-005571?style=flat-square&logo=elastic&logoColor=white)
![KQL](https://img.shields.io/badge/KQL-333333?style=flat-square)
![VirusTotal](https://img.shields.io/badge/VirusTotal-394EFF?style=flat-square&logo=virustotal&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-C8102E?style=flat-square)
![TryHackMe](https://img.shields.io/badge/TryHackMe-212C42?style=flat-square&logo=tryhackme&logoColor=white)

## 🗂️ Structure

```
write-ups/
└── thm-soc-phishing-01/     TryHackMe SOC Simulator, phishing scenario
    ├── alert-8816-en.md
    ├── alert-8816-ru.md
    └── screenshots/
```
