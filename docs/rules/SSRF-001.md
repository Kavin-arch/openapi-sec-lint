# SSRF-001 — URL-like request field lacks a constraint

Flags unconstrained callback, webhook, endpoint, registry, and checkout URL
inputs, plus generic URLs when the operation context suggests the service will
fetch or connect to them. Descriptive links, icon URLs, and redirect/return
targets are excluded because they do not by themselves show server-side
fetching. Schema constraints alone do not prevent server-side request forgery.

**Review:** allowlist destinations and schemes, validate resolved IP addresses,
and enforce outbound network controls in the service.

**References:** OWASP API Security Top 10 API7:2023 Server Side Request Forgery;
CWE-918 Server-Side Request Forgery (SSRF).
