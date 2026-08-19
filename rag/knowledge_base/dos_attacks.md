# Denial of Service (DoS) Attack Signatures & Technical Reference

## Overview
Denial of Service (DoS) attacks aim to disrupt service availability by exhausting target server resources, including CPU, memory, socket descriptors, and worker thread pools. In network flow telemetry (such as CICIDS2017), DoS attacks manifest as persistent, targeted flow patterns targeting specific web application ports (e.g., HTTP port 80 or HTTPS port 443).

## Key Flow Characteristics & Metrics
- **Target Destination Ports**: Almost exclusively web service ports (Port 80 HTTP, Port 443 HTTPS).
- **Flow Duration**: Frequently long flow durations ranging from several seconds to over 80 seconds per connection session (e.g., Slowloris and Slowhttptest keep socket connections open intentionally).
- **Backward Packet Payload Size**: High mean backward packet lengths (`bwd_packet_length_mean` > 1,000 bytes) due to target servers returning large HTTP response bodies (e.g., HTTP 200 OK or 503 Service Unavailable pages) in response to DoS requests like DoS GoldenEye and DoS Hulk.
- **Payload Variance**: Extreme spread in forward packet lengths (`fwd_packet_length_max` - `fwd_packet_length_min` > 500 bytes) caused by randomized user-agent HTTP headers injected by attack tools like DoS Hulk.
- **Inter-Arrival Timing**: High inter-arrival time mean (`flow_iat_mean` > 1,000,000 microseconds) in connection-exhaustion attacks (Slowloris) designed to bypass simple rate-limiting rules while keeping web server thread pools fully occupied.

## Common DoS Variants in Enterprise Telemetry
1. **DoS Hulk**: Generates high-volume HTTP requests with randomized headers to prevent web cache hits and exhaust server memory.
2. **DoS GoldenEye**: Uses dual-keepalive HTTP headers to force servers to maintain persistent TCP sockets until resources collapse.
3. **DoS Slowloris**: Sends partial HTTP headers slowly over extended periods, holding socket descriptors open until connection limits are breached.
4. **DoS Slowhttptest**: Submits incomplete HTTP POST bodies with small chunk delays to exhaust web server worker threads.

## Triage & Analysis Guidelines
When evaluating an alert flagged for DoS:
- Verify if the destination port is an active web service (e.g., Port 80/443).
- Check if backward packet length metrics indicate heavy web server response traffic.
- Distinguish from benign heavy downloads by evaluating flow duration and inter-packet arrival consistency.
