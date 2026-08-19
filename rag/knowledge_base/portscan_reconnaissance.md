# PortScan & Network Reconnaissance Technical Reference

## Overview
PortScan and network reconnaissance activities involve systematic probing of network hosts to discover open TCP/UDP ports, active services, operating system versions, and potential security vulnerabilities prior to launching targeted exploitation.

## Key Flow Characteristics & Metrics
- **Extremely Short Flow Durations**: Median flow durations are exceptionally low (`flow_duration` < 500 microseconds, often < 100 microseconds).
- **High Packet Rates**: Extremely high `flow_packets_per_sec` (> 1,000 to > 35,000 packets/sec) due to fast automated scanning sweeps (Nmap, Masscan).
- **Single-Packet SYN Probes**: Single forward packet (`total_fwd_packets` == 1) with zero backward response packets (`total_bwd_packets` == 0) when probing closed or filtered ports.
- **Zero Forward Payload**: Probes carry 0 bytes of application payload data (`total_length_of_fwd_packets` == 0.0).
- **Diverse High Destination Ports**: Probes target wide ranges of destination ports (e.g., sequential or randomized high ports like 13456, 20031, 1417).

## Reconnaissance Tactics & Patterns
1. **TCP SYN Stealth Scan (Half-Open)**: Sends TCP SYN packets and analyzes SYN-ACK or RST responses without completing the 3-way handshake.
2. **UDP Port Scan**: Sends empty UDP datagrams to discover ICMP port unreachable responses.
3. **Sequential Port Sweep**: Probes consecutive port numbers on a single target IP host in rapid succession.
4. **Horizontal Subnet Sweep**: Probes a single specific port (e.g., SMB 445 or RDP 3389) across multiple internal IP addresses.

## SOC Triage Guidance
- Distinguish between external internet probing and internal lateral movement port scans.
- Verify if the probing source IP is an authorized internal vulnerability scanner (e.g., Nessus/Qualys) or an unknown suspicious host.
- Evaluate whether the scan was followed by targeted exploitation attempts against identified open ports.
