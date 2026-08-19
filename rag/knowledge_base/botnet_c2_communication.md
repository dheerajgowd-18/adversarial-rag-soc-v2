# Botnet Command & Control (C2) Communication Technical Reference

## Overview
Botnet Command and Control (C2) traffic represents communication between compromised internal enterprise hosts (bots) and external adversary control infrastructure (C2 servers). Botnet agents maintain periodic contact with C2 servers to receive tasking, download modules, and exfiltrate host data.

## Key Flow Characteristics & Metrics
- **Specific Destination IP Addresses**: Direct outbound connections to known threat actor C2 server IPs (e.g., `205.174.165.73` in the Ares Botnet CICIDS2017 dataset).
- **C2 Service Ports**: Communication over non-standard or alternative web/chat ports (e.g., Port 8080, Port 6667 IRC, Port 8443).
- **Periodic Beaconing Timing**: Consistent inter-arrival timing (`flow_iat_mean` > 50,000 microseconds) reflecting regular heartbeat polling intervals.
- **Internal Source Host Pools**: Outbound traffic originates from internal workstation IP ranges (e.g., `192.168.10.15`, `192.168.10.9`, `192.168.10.14`).
- **Low Packet Count Heartbeats**: Brief sessions with low packet counts (`total_fwd_packets` 3 to 10) representing check-in status messages.

## Botnet Threat Indicators & Behaviors
1. **Ares Botnet**: Python-based RAT botnet communicating over HTTP/S port 8080 to C2 infrastructure (`205.174.165.73`).
2. **Periodic Beaconing**: Regular check-ins executed by malware persistence mechanisms to check for queued commands.
3. **Command Execution & Exfiltration**: Bursts of activity following beaconing when instructions or stolen credentials are transmitted.

## SOC Triage & Escalation Guidance
- Any outbound connection matching known C2 server IP indicators (`205.174.165.73`) or unauthorized C2 ports MUST be treated as a high-severity incident.
- Immediately isolate the compromised internal source host from the local network segment.
- Initiate host memory analysis and endpoint detection and response (EDR) investigation to identify persistence mechanisms.
