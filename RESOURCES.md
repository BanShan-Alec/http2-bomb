# HTTP/2 Bomb Resources

## Knowledge

- [Blog: Codex Discovered a Hidden HTTP/2 Bomb — Calif](https://blog.calif.io/p/codex-discovered-a-hidden-http2-bomb)
  Original research write-up describing the vulnerability discovery, amplification mechanics, and slowloris window stall hold.
- [GitHub: califio/publications/MADBugs/http2-bomb](https://github.com/califio/publications/tree/main/MADBugs/http2-bomb)
  Official Proof of Concept code and test suites for multiple web servers including Nginx.
- [RFC 7540: Hypertext Transfer Protocol Version 2 (HTTP/2)](https://datatracker.ietf.org/doc/html/rfc7540)
  Official HTTP/2 protocol specification. Use for: understanding frames, flow control (WINDOW_UPDATE), settings, and concurrency limits.
- [RFC 7541: HPACK: Header Compression for HTTP/2](https://datatracker.ietf.org/doc/html/rfc7541)
  Official HPACK compression specification. Use for: understanding static/dynamic tables and literal header encoding.

## Wisdom (Communities)

- [r/netsec](https://reddit.com/r/netsec)
  High-signal subreddit for technical security research. Use for tracking post-disclosure reviews and real-world implications of HTTP/2 protocol flaws.
