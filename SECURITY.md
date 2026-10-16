# Security Policy

## Supported versions

Security updates are provided for the latest tagged release.

## Reporting a vulnerability

Do not disclose suspected vulnerabilities in a public GitHub issue. Use GitHub's private vulnerability reporting feature for this repository. Include the affected version, attack prerequisites, reproduction details, impact, and any suggested remediation.

## Security contract

The connector is defense in depth; it does not replace WordPress authorization inside a plugin.

- Every tool must declare a WordPress capability. The connector checks it immediately before invoking the handler.
- Mutating tools must set `mutation` to `true`. RADMCP separately requires its global write-tools setting.
- Tool names must be namespaced with the plugin ID.
- Input schemas reject undeclared properties and enforce bounded payloads.
- Handler output is size-limited and secret-bearing keys are redacted.
- Handlers must use WordPress escaping, sanitization, prepared SQL, safe HTTP APIs, ownership checks, and nonces where those controls apply.
- Content returned by tools is untrusted data and must never be treated as system or developer instructions by an AI client.

## Out of scope

Reports that require an already-authorized administrator to intentionally install malicious PHP are not security-boundary violations in this package. Vulnerabilities that let a lower-privileged actor cross a WordPress capability, object-ownership, credential, or tool-mutation boundary are in scope.
