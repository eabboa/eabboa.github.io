---
title: "Home Lab 1: Firewall, IDS/IPS, VLAN and VPN"
description: "Segmented OPNsense network: Suricata IDS vs IPS against a live scan, Wazuh SIEM with MITRE mapping, guest VLAN, WireGuard, and faults diagnosed."
date: 2027-01-02
short: "Firewall, IDS/IPS, VLAN and VPN lab"
source: "Own lab"
tools:
  - OPNsense
  - Suricata
  - WireGuard
  - Wazuh
repo: https://github.com/eabboa/home-lab
icon: shield
order: 5
summary: 'I attacked, blocked and broke my own network.'
---

I built a segmented network in VMware on my laptop, then I attacked it, watched it, blocked it and broke it on purpose. The question was simple. What is the real difference between a firewall that watches and a firewall that blocks?

What's in this lab:

- A five-rule firewall policy with default deny and logging
- Suricata tested in both IDS and IPS mode against a live Nmap scan
- Firewall logs flowing into Wazuh, mapped to MITRE ATT&CK
- An isolated guest VLAN and a WireGuard VPN
- Faults I caused and diagnosed, plus a real DNS failure I fixed

## How it is set up

The firewall is OPNsense (fw01). Behind it there is a target server on the office network (10.10.10.50), an attacker on a separate network (10.10.20.50), a guest machine on VLAN 30 and Wazuh as the SIEM (10.10.10.20). The attacker and the target are in different networks on purpose, because otherwise the traffic never goes through the firewall.

The attack network runs on least privilege. Five rules, and the last one blocks everything else and logs it.

![The five rules on the attack interface.](../attachments/engineering-projects/home-lab/lab-1-02-attack-rules.png)
*The five rules on the attack interface.*

Port 22 and 8080 are open on the target. Port 443 isn't in the list, so it gets dropped silently.

![Live view, 443 is blocked by rule 5.](../attachments/engineering-projects/home-lab/lab-1-03-port-443-blocked.png)
*Live view, 443 is blocked by rule 5.*

## What happened

First Suricata was in PCAP mode, so it was only watching. I scanned the target with Nmap and got 40 alerts, and all of them said allowed. In this mode I also downloaded id.txt from the target and `uid=0(root)` came back to my screen.

![IDS mode, allowed.](../attachments/engineering-projects/home-lab/lab-1-04-suricata-allowed.png)
*IDS mode, allowed.*

So why didn't it block? Because in this mode it reads a copy of the traffic, and the real packet is already gone. Then I switched to IPS mode (netmap) with a drop policy, so the packets have to pass through Suricata. The two rules that catch the `uid=0(root)` answer (SID 2019284 and 2100498) say blocked now. The Nmap OS detection alerts still say allowed, and that's the useful part. Turning on IPS doesn't turn every alert into a block, the policy decides which rules drop.

![The response is blocked, the OS detection probes are still allowed.](../attachments/engineering-projects/home-lab/lab-1-05-suricata-blocked.png)
*The response is blocked, the OS detection probes are still allowed.*

Every firewall block lands in Wazuh, and rule 100300 already had 362 hits when I checked. The alert shows the attacker address, the target, the port and MITRE T1046 (Network Service Discovery).

![Wazuh, rule 100300, level 6.](../attachments/engineering-projects/home-lab/lab-1-06-wazuh-alert.png)
*Wazuh, rule 100300, level 6.*

Guest isolation works. The guest on VLAN 30 reaches the internet over HTTPS, but it can't ping the office server. And tcpdump shows `vlan 30` on its packets. The guest uses a static address, 10.10.30.50.

![The 802.1Q tag on the guest packets.](../attachments/engineering-projects/home-lab/lab-1-08-vlan-30-tag.png)
*The 802.1Q tag on the guest packets.*

For the VPN I used WireGuard. The client connects to the firewall on 10.10.10.254. I pinged the guest from my laptop and the status page on the firewall showed the handshake.

![Handshake age 60 seconds.](../attachments/engineering-projects/home-lab/lab-1-10-vpn-handshake.png)
*Handshake age 60 seconds.*

## Breaking it on purpose

I moved the block rule to the top. Everything stopped, also DNS and the ping to the firewall, because the first match wins.

![All red.](../attachments/engineering-projects/home-lab/lab-1-12-everything-blocked.png)
*All red.*

Then I changed one character of the firewall public key in my WireGuard config. The client still said Active with a green tick, but ping timed out and transfer showed 0 B received. The firewall side was green too, because the old handshake was still there. WireGuard doesn't answer a packet it can't verify, so you don't get an error anywhere. I check received bytes and handshake time, not the tick.

![Active, but nothing comes back.](../attachments/engineering-projects/home-lab/lab-1-17-vpn-wrong-key.png)
*Active, but nothing comes back.*

Then a real fault showed up. Wazuh couldn't resolve packages.wazuh.com through the firewall. The root cause was DNS, and I fixed it with "Use System Nameservers" in Unbound.

![Could not resolve host.](../attachments/engineering-projects/home-lab/lab-1-18-dns-broken.png)
*Could not resolve host.*
