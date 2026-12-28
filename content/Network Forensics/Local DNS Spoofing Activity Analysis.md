---
title: "DNS Spoofing Detection in Wireshark: Finding the Rogue Response"
description: "Detect local DNS spoofing in a PCAP with Wireshark: filters for DNS responses, matching transaction IDs, and spotting the rogue host that answered for the login portal."
date: 2026-03-04
modified: 2026-12-28
short: "DNS spoofing against a login portal"
source: "TryHackMe, Man-in-the-Middle Detection"
tools:
  - Wireshark
attack:
  - T1557
answer:
  - 'What happened | A machine on the local network answered DNS questions about the company login page.'
  - 'How I found it | Hid the real DNS server''s answers with a Wireshark filter and looked at what was left.'
result: '192.168.10.55 was pretending to be the real DNS server, 192.168.10.2.'
---

## 1. Executive Brief

**Scenario:** A network packet capture (PCAP) analysis investigated anomalous DNS resolution targeting the internal corporate login portal (`corp-login.acme-corp.local`).

**Goal:** Isolate anomalous DNS traffic, identify the rogue responding source, and confirm active Adversary-in-the-Middle (AitM) execution.

**Business Impact:** DNS spoofing enables silent redirection to fraudulent infrastructure for credential harvesting. Unmitigated, this results in unauthorized network access and compromise of corporate accounts.

````mermaid
flowchart LR

classDef input fill:#4A90D9,color:#fff

classDef process fill:#6B7280,color:#fff

classDef decision fill:#F59E0B,color:#fff

classDef output fill:#10B981,color:#fff

subgraph Triage

I1([Detect Anomalous DNS])

P1[Filter DNS Responses]

P2[Identify Rogue IP]

end

subgraph Analysis

D1{Is Spoofing Confirmed}

P3[Analyze Other Causes]

end

subgraph Remediation

O1[[Isolate Attacker Host]]

O2[[Flush Victim Caches]]

O3[[Apply Network Hardening]]

end

I1 --> P1

P1 --> P2

P2 --> D1

D1 -->|Yes| O1

D1 -->|No| P3

O1 --> O2

O2 --> O3

class I1 input

class P1,P2,P3 process

class D1 decision

class O1,O2,O3 output
````

## 2. The Investigation

**Trigger:** Unsolicited DNS responses and multiple responses for a single query ID originating from an unauthorized internal source IP.

**Analysis:** MITRE ATT&CK T1557 (Adversary-in-the-Middle)

Initial triage isolated DNS response packets to identify unauthorized resolvers using the Wireshark filter `dns.flags.response==1`.

![Wireshark filter dns.flags.response==1 listing DNS responses](../attachments/network-forensics/wireshark-filter-dns-flags-response-1-listing-dns-responses.webp)


**Observation:** An unauthorized internal IP address generated DNS replies for the corporate login portal.

**Inference:** A rogue host is attempting to poison local DNS caches.

Scope was narrowed to the targeted domain: `dns && dns.qry.name == "corp-login.acme-corp.local"`.

![Wireshark DNS queries and responses for corp-login.acme-corp.local](../attachments/network-forensics/wireshark-dns-queries-and-responses-for-corp-login-acme.webp)


**Observation:** Victim host (`192.168.10.10`) generated legitimate DNS requests for the internal login portal. The rogue response successfully matched the victim's DNS Transaction ID (`dns.id`), a strict prerequisite for successful cache poisoning.

**Inference:** The attacker is actively monitoring local traffic to inject malicious responses matching the victim's request parameters.

Legitimate responses from the authorized internal domain controller/DNS server (`192.168.10.2`) were filtered out: `dns.flags.response == 1 && ip.src != 192.168.10.2 && dns.qry.name == "corp-login.acme-corp.local"`. Layer 2 analysis was conducted alongside this to verify routing manipulation.

![Wireshark showing the DNS responses that did not come from the legitimate server](../attachments/network-forensics/wireshark-showing-the-dns-responses-that-did-not-come.webp)

**Observation:** Host `192.168.10.55` masqueraded as the legitimate DNS server. Layer 2 analysis confirmed this was preceded by gratuitous ARP broadcasts from the attacker's MAC address, establishing the network intercept.

**Inference:** DNS spoofing and ARP poisoning are confirmed. The rogue device (`192.168.10.55`) is intercepting victim traffic to execute a redirection attack.

## 3. Findings & Artifacts (IOCs)

|**Artifact Type**|**Value**|**Context**|
|---|---|---|
|**Malicious IP**|`192.168.10.55`|Rogue DNS responder (Attacker)|
|**Targeted Domain**|`corp-login.acme-corp.local`|Intended spoofing target|
|**Victim IP**|`192.168.10.10`|Host receiving poisoned DNS records|
|**Spoofed Service**|`192.168.10.2`|Authorized internal DNS server impersonated|

## 4. Remediation & Hardening

**Immediate Containment:**

- Isolate host `192.168.10.55` from the network to halt the AitM attack.
    
- Execute `ipconfig /flushdns` and `arp -d *` on the victim machine (`192.168.10.10`) to clear poisoned caches.
    
- Force a password reset for the user associated with the victim machine.
    

**Strategic Hardening:**

- Enforce HTTPS and HTTP Strict Transport Security (HSTS) on the `corp-login` portal to neutralize credential harvesting via downgrade or redirection attacks, rendering DNS spoofing ineffective against the application.
    
- Implement Dynamic ARP Inspection (DAI) and DHCP Snooping on network switches to prevent Layer 2 manipulation.
    
- Configure SIEM alerts for short DNS Time-To-Live (TTL) values, duplicate DNS responses to a single query ID, and unauthorized internal hosts responding on port 53.
    
- If external infrastructure was involved in the redirect payload, document and share indicators with USOM for national threat intelligence tracking.
