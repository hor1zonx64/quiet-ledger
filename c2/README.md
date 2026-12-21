# c2/

Planned C2 transport blending (not yet implemented):

- Havoc HTTPS listener profile + TLS reverse proxy / redirector (e.g. Caddy
  forwarding to the teamserver HTTP listener).
- SMB named-pipe listener as a fallback transport.
- Custom URIs / headers / user-agent and longer sleep + jitter.
