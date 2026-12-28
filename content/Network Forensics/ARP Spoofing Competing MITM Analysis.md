---
title: "ARP Spoofing in Wireshark: Two Competing MITM Attackers"
description: "Detect ARP spoofing in Wireshark: the display filters that expose gratuitous ARP floods, and how two MAC addresses fought over the same gateway IP in one PCAP."
date: 2026-02-20
modified: 2026-12-28
short: "ARP spoofing: two attackers fighting over one gateway"
source: "TryHackMe, Man-in-the-Middle Detection"
tools:
  - Wireshark
attack:
  - T1557.002
answer:
  - 'What happened | A device told the whole network that it was the gateway, so the traffic would pass through it.'
  - 'How I found it | Filtered ARP replies in Wireshark and checked who claimed the gateway address.'
result: 'Two different devices were claiming 192.168.10.1 at the same time.'
---

## Key Takeaways

- Successfully identified and isolated overlapping Adversary-in-the-Middle (AiTM) attacks within a noisy network capture.
    
- Demonstrated proficiency in filtering and analyzing Layer 2 protocols (ARP) to detect unauthorized network manipulation.
    
- Formulated enterprise-grade remediation strategies, including Dynamic ARP Inspection (DAI), to prevent Layer 2 poisoning

## 1. Simulated Impact

Analysis of the provided network capture (`network_traffic.pcap`) confirmed an active Adversary-in-the-Middle (AiTM) attack targeting the local network gateway (`192.168.10.1`). 

Two distinct rogue devices were observed conducting simultaneous Address Resolution Protocol (ARP) cache poisoning. 

This activity allows the unauthorized interception and potential manipulation of outbound subnet traffic. Immediate isolation of the offending switch ports is required.

## 2. The Investigation

**Trigger:** Identification of a disproportionately high volume of ARP broadcasts within the standard network traffic baseline.

**Analysis:** This activity maps directly to **MITRE ATT&CK T1557.002** (Adversary-in-the-Middle: ARP Cache Poisoning).

The PCAP file was initially filtered using `arp.opcode == 1` to establish a baseline of standard "who-has" requests. Subsequently, the filter was shifted to `arp.opcode == 2` to analyze "is-at" responses. This revealed a significant flood of Gratuitous ARP (GARP) messages, unsolicited replies typically used for hardware changes or failover, but highly suspicious in this volume.

![Wireshark ARP filter showing 02:aa:bb:cc:00:01 claiming the gateway IP](../attachments/network-forensics/wireshark-arp-filter-showing-02-aa-bb-cc-00.webp)


- **Observation:** A single host associated with MAC address `02:aa:bb:cc:00:01` was aggressively broadcasting itself as the owner of the gateway IP address (`192.168.10.1`). 

- **Inference:** This is a definitive indicator of an active ARP spoofing attempt. The malicious host is attempting to poison the ARP caches of other devices on the subnet, forcing them to route outbound traffic through the attacker's machine rather than the legitimate router.

Further refinement of the display filter (`arp.opcode == 2 && arp.src.proto_ipv4 == 192.168.10.1`) uncovered an escalation in the attack pattern.

![Wireshark showing two MAC addresses claiming gateway 192.168.10.1](../attachments/network-forensics/wireshark-showing-two-mac-addresses-claiming-gateway-192-168.webp)


- **Observation:** Two distinct MAC addresses (`02:aa:bb:cc:00:01` and `02:fe:fe:fe:55:55`) were observed continuously transmitting Gratuitous ARP replies, both asserting ownership of the gateway IP (`192.168.10.1`).

- **Inference:** Two separate malicious actors (or misconfigured rogue devices) are simultaneously executing ARP poisoning attacks. They are actively competing for the MITM position on the same network segment, creating a "**tug-of-war**" for routing dominance.

## 3. Findings & Artifacts (IOCs)

|**Indicator Type**|**Value**|**Context**|
|---|---|---|
|**Target Gateway IP**|`192.168.10.1`|Spoofed IP Address|
|**Malicious MAC A**|`02:aa:bb:cc:00:01`|Rogue device asserting gateway ownership|
|**Malicious MAC B**|`02:fe:fe:fe:55:55`|Secondary rogue device asserting gateway ownership|
|**Attack Vector**|GARP Flooding|Abuse of ARP `opcode 2` without preceding `opcode 1`|

## 4. Remediation & Hardening

**Immediate Mitigation:**

1. **Port Isolation:** Administratively disable the physical switch ports terminating the connections for MAC addresses `02:aa:bb:cc:00:01` and `02:fe:fe:fe:55:55`.
    
2. **Cache Clearance:** Execute ARP cache flushes (`arp -d *` or OS equivalent) on all affected subnet endpoints and the local router to force re-resolution of the legitimate gateway MAC.
    

**Long-Term Prevention (Root Cause Fix):**

1. **Dynamic ARP Inspection (DAI):** Implement DAI on all managed switches. This enforces strict IP-to-MAC binding verification by cross-referencing ARP packets against the DHCP snooping binding database, dropping invalid payloads.
    
2. **Port Security:** Enable strict MAC address limiting per switch port to prevent rogue devices from easily connecting and flooding the segment.
