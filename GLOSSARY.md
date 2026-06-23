# HTTP/2 Bomb Glossary

Glossary of key concepts relating to the HTTP/2 Bomb vulnerability (CVE-2026-49975).

## Terms

**HTTP/2 (Hypertext Transfer Protocol Version 2)**:
A major revision of the HTTP network protocol used by the World Wide Web, featuring multiplexing, header compression (HPACK), and flow control.
_Avoid_: HTTP/1.1, SPDY

**HPACK**:
The compression format specified in RFC 7541 specifically designed for HTTP/2 headers to reduce header size overhead over TLS connections.
_Avoid_: gzip, deflate

**Dynamic Table**:
A stateful table maintained by both the HTTP/2 client and server during a connection, where headers can be added dynamically and referenced later by index.
_Avoid_: Static Table, Cache

**Flow Control**:
A protocol-level mechanism in HTTP/2 that prevents a sender from overwhelming a receiver with too much data. It is managed via windows per-stream and per-connection.
_Avoid_: Congestion control, TCP flow control

**HEADERS Frame**:
The HTTP/2 frame type (0x1) used to open a stream and carry HTTP headers. Unlike DATA frames, HEADERS frames are NOT subject to flow control.
_Avoid_: DATA Frame, SETTINGS Frame

**DATA Frame**:
The HTTP/2 frame type (0x0) used to carry the actual request or response body. These frames are subject to flow control.
_Avoid_: HEADERS Frame, PING Frame

**WINDOW_UPDATE Frame**:
The HTTP/2 frame type (0x8) used to update the flow-control window size, allowing the sender to transmit more DATA frames.
_Avoid_: SETTINGS Frame, RST_STREAM Frame

**Slowloris**:
A class of Denial of Service (DoS) attack where an attacker holds server connections open by sending request data very slowly or withholding updates, tying up server resources.
_Avoid_: Flood attack, DDoS

**VmRSS (Virtual Memory Resident Set Size)**:
The portion of a process's memory that is held in RAM (Resident Set Size). This represents the actual physical memory used by the process.
_Avoid_: VmSize, Virtual Memory size

**Bookkeeping Amplification**:
A memory amplification technique where an attacker forces a server to allocate metadata or structure bookkeeping entries that are much larger than the wire payload itself.
_Avoid_: CPU amplification, bandwidth amplification
