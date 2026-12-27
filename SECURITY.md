# Security policy

## Reporting

Please report vulnerabilities in private through [GitHub security advisories](https://github.com/rahuljoshua77/tameng/security/advisories/new). Do not open a public issue.

These count as vulnerabilities:

- a request that gets an attack past Tameng because of a flaw in how it parses, decodes or scores traffic
- a way to make Tameng block, slow down or lock out other people
- text in traffic that changes what the AI panel is allowed to do
- personal data or secrets reaching logs, the dashboard or the AI provider unmasked
- access to either dashboard without the right credentials, or to more than a role allows
- a way to make an agent do what its own configuration does not allow
- an event or a feed that makes the server run code, reach into the network behind it, or stop

An attack that no rule covers yet is a gap rather than a vulnerability. If publishing it would help attackers, report it in private anyway.

Include a minimal request and the commit you tested. Use invented data only. Test against `tameng demo` or a system you own.

## Supported versions

Tameng is at an early stage. Only the latest commit on `main` receives fixes.
