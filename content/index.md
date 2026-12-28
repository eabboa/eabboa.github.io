---
title: Enes Arda Baydaş
seoTitle: "Enes Arda Baydaş | Entra ID, Microsoft Sentinel and SOC Automation"
modified: 2026-12-28
socialImage: og-home.png
description: I build Microsoft security automation, from Entra ID identity lifecycle to AI-augmented SOC triage. SC-300, SC-200, Security+, TryHackMe top 1% globally. Marmara MIS student in Istanbul.
---

Istanbul, Türkiye

## What I Build

I work in cybersecurity on the Microsoft stack, with identity as my depth: the place where Entra ID, access and detection meet. I also take manual SOC workflows apart and rebuild them as asynchronous, AI-augmented pipelines: systems that do the collection and enrichment an analyst would otherwise do by hand, and hand back a verdict.

Second-year MIS student at Marmara University. Spring 2027 Erasmus exchange at Fontys, Eindhoven.

## Availability

Open to remote part-time work now.
Contact: enesardabaydas@gmail.com

## Proof of Work

### ⚙️ Engineering & Automation
* **[Entra ID Joiner-Mover-Leaver Lab](Entra%20ID%20Joiner-Mover-Leaver%20Lab.md):**
  HR-driven user lifecycle automation in Entra ID with PowerShell and Microsoft Graph,
  plus Conditional Access, PIM, entitlement management and access reviews. Every
  control is backed by a screenshot and documented against ISO 27001 controls.
* **[Sentinel-Native AI-Augmented Triage Agent](Sentinel%20Native%20AI-Augmented%20Triage%20Agent.md):**
  A triage workflow on LangGraph and the Azure REST APIs, running with no stored
  credentials and no infrastructure cost. Enriches incidents with VirusTotal and
  AbuseIPDB, retrieves context through ChromaDB RAG, maps findings to MITRE ATT&CK,
  and holds a human-in-the-loop approval gate before anything is acted on. Replaced
  blocking API calls with `asyncio`, so CTI enrichment and incident polling run
  concurrently.
* **[Autonomous Tier 1 Phishing Triage Pipeline](Autonomous%20Tier%201%20Phishing%20Triage%20Pipeline.md):**
  A design for a two-process SOC automation system pairing a LangGraph ReAct agent
  with a FastMCP tool server. Design target: handle email ingestion and live threat
  intelligence lookups, then route verdicts into Splunk.
* **[GSB WiFi Repair Script (Turkish)](GSB%20WiFi%20Giris%20Sayfasi%20Acilmiyor.md):**
  A Windows tool for students whose dorm Wi-Fi login page won't open. It finds the layer
  where the connection breaks, tries the fixes in order and can undo most of them.

## Certifications

* [Microsoft SC-200](https://learn.microsoft.com/api/credentials/share/en-us/EnesArdaBaydas/18E06B949C9473C9?sharingId=5E0D79BADBC8A7B9) — Security Operations Analyst
* [Microsoft SC-300](https://learn.microsoft.com/api/credentials/share/en-us/EnesArdaBaydas/8F56F86C1E924BEE?sharingId=5E0D79BADBC8A7B9) — Identity and Access Administrator
* [CompTIA Security+](https://www.credly.com/badges/81193545-fc7d-464f-98f3-d27dd681e688/linked_in_profile) (810/900)
* TryHackMe — SOC Level 1 completed, top 1% globally

### 🔬 Lab Research & Write-ups
* **[Malware Analysis](Malware-Analysis/):** Static and dynamic triage of
  obfuscated payloads (Cryptbot, loaders). Memory forensics on WannaCry and
  Agent Tesla VBA droppers.
  Read: [WannaCry with Volatility 3](WannaCry%20Memory%20Forensics%20Analysis.md), [Agent Tesla dropper](Agent%20Tesla%20VBA%20Dropper.md)
* **[Network Forensics](Network-Forensics/):** PCAP analysis of C2 traffic,
  ARP and DNS spoofing, Cobalt Strike and IcedID infections.
  Read: [ARP spoofing](ARP%20Spoofing%20Competing%20MITM%20Analysis.md), [DNS spoofing](Local%20DNS%20Spoofing%20Activity%20Analysis.md), [SSL stripping](SSL%20Stripping%20Analysis.md), [Cobalt Strike and IcedID](CobaltStrike%20and%20IcedID%20Infection.md), [HawkEye keylogger](HawkEye%20Keylogger.md)
* **[Detection Engineering](Detection-Engineering/) & [SIEM Hunting](SIEM-Hunting/):**
  Splunk and ELK hunting, custom YARA and Snort signatures, Atomic Red Team
  emulation against Sysmon.
  Read: [Atomic Bird Goes Purple](Atomic%20Red%20Team%20Emulation.md), [ItsyBitsy in Kibana](BITSAdmin%20LOLBin%20C2%20Traffic%20in%20Kibana.md), [BITS Jobs hunt](LOLBin%20C2%20Beaconing%20via%20BITS%20Jobs.md), [AI as C2](AI%20as%20C2%20Theoretical_Analysis.md)
* **[Incident Response](Incident-Response/):** Playbook containment and forensic
  timeline reconstruction on live breach scenarios (Boogeyman, Follina).
  Read: [Boogeyman 1](Boogeyman1%20Phishing%20DNS%20Exfiltration.md), [Boogeyman 2](Boogeyman2%20Macro%20to%20C2%20Memory%20Analysis.md), [Tempest](Tempest%20IR%20Follina%20Killchain.md)

## Languages

* English
* Turkish (native)

## Technical Arsenal

* **Frameworks:** MITRE ATT&CK®, MITRE D3FEND™, Unified Kill Chain
* **Cloud & Identity Automation:** Azure, Entra ID, Conditional Access, PIM, PowerShell, Microsoft Graph
* **SIEM / EDR:** Microsoft Sentinel, Microsoft Defender XDR, Splunk (SPL), Elastic (ELK), Sysmon
* **AI-Assisted Development:** LangGraph, Python, FastMCP, asyncio
* **Network Analysis:** Wireshark, Snort, Zeek, Brim