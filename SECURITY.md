# Security policy

## Reporting

Please report vulnerabilities in private through [GitHub security advisories](https://github.com/rahuljoshua77/tameng/security/advisories/new). Do not open a public issue. If that page is not available to you, open an issue that only asks for a private way to reach the maintainer, without any detail.

Please give us time to fix the problem before you publish it. The conversation takes place in the advisory.

These count as vulnerabilities:

- a request that gets an attack past Tameng because of a flaw in how it parses, decodes or scores traffic
- a way to make Tameng block, slow down or lock out other people
- text in traffic that changes what the AI panel is allowed to do
- secrets, tokens, e-mail addresses or telephone numbers reaching logs, the dashboard or the AI provider unmasked, or public network addresses reaching the AI provider (in the evidence on the dashboard and in the log they stay readable on purpose)
- access to either dashboard without the right credentials, or to more than a role allows
- a way to make an agent do what its own configuration does not allow
- an event or a feed that makes the server run code, reach into the network behind it, or stop

This covers the gateway, the server, the agent, the module for Caddy, the installer in `scripts/install.sh` and the container image.

An attack that no rule covers yet is a gap rather than a vulnerability. If publishing it would help attackers, report it in private anyway.

Include a minimal request, and the version that `tameng version` prints, or the commit you tested. Use invented data only. Test against `tameng demo` or a system you own.

## Supported versions

Tameng is at an early stage (version 0.x). Fixes go into `main` and come out in the next release. Older releases get no patches, so run the latest one:

- `tameng version` shows what you run, and the [releases](https://github.com/rahuljoshua77/tameng/releases) show the newest.
- `ghcr.io/rahuljoshua77/tameng:latest` is the image of the newest release.
- The [changelog](CHANGELOG.md) lists what each release changed.
