# Distributed Denial of Service (DDoS) Technical Reference

## Overview
Distributed Denial of Service (DDoS) attacks leverage multiple distributed host nodes (botnets, compromised reflectors, or stresser tools like LOIC) to overwhelm network infrastructure, firewalls, or web applications with massive aggregate traffic volumes.

## Key Flow Characteristics & Metrics
- **Multi-Source Aggregation**: Unlike single-source DoS, DDoS traffic originates from multiple distinct source IP addresses (e.g., 172.16.0.x pool) converging on a single target destination IP (e.g., 192.168.10.50).
- **Protocol Distribution**: Dominantly TCP (80% HTTP/HTTPS floods via LOIC) with secondary UDP (20% UDP packet flooding) for volumetric saturation.
- **High Throughput & Bandwidth**: High `flow_bytes_per_sec` (> 50,000 bytes/sec) and elevated `flow_packets_per_sec` per flow session.
- **Asymmetric Response Amplification**: High backward packet ratios (`total_bwd_packets` >= 5 * `total_fwd_packets`) when targeting reflective web servers or DNS/NTP infrastructure.
- **Sustained Flow Durations**: Medium to long flow durations (3 to 15+ seconds) as attack nodes maintain continuous flooding streams.

## DDoS Attack Vector Profiles
1. **LOIC HTTP Flood**: Low Orbit Ion Cannon stresser tool generating rapid HTTP GET requests over TCP port 80 to overwhelm application servers.
2. **UDP Packet Flood**: High-rate UDP datagram stream targeted at open or closed UDP ports to exhaust network interface bandwidth and firewall session tables.
3. **Reflective Amplification**: Exploiting third-party UDP services to reflect and amplify packet volumes toward the target internal host.

## SOC Triage Guidance
- Confirm target host criticality and service impact.
- Check if traffic originates from multiple external/attacker source IP addresses.
- Evaluate whether firewall or upstream ISP rate-limiting/scrubbing triggers are recommended.
