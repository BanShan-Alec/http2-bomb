# Mission: HTTP/2 Bomb Vulnerability & Network Security

## Why
Through hands-on study of the HTTP/2 Bomb vulnerability (CVE-2026-49975), understand HTTP/2 protocol frames, flow control mechanisms, HPACK header compression, resource exhaustion, and methods for mitigating protocol-level DoS attacks. The goal is to build deep, practical knowledge of network security that can be applied to real-world application protection.

## Success looks like
- Successfully build a vulnerable Nginx environment inside Docker.
- Write and execute a Python-based Proof of Concept to trigger the HTTP/2 Bomb vulnerability.
- Observe and explain the massive memory amplification on the Nginx worker process in real-time.
- Understand and explain the root causes: HPACK compression bookkeeping amplification and Slowloris flow-control hold.
- Successfully verify the mitigation strategies (e.g., configuring header size/count limits, protocol verification).

## Constraints
- Local environment running Windows with Docker and Python 3.14 available.
- Rely on standard libraries and tools inside Docker for the lab setup.

## Out of scope
- Sourcing or synthesizing other unrelated CVE exploits.
- General HTTP/1.1 vulnerabilities not relevant to HTTP/2.
