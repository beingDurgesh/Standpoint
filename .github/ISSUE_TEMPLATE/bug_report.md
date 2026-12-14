---
name: Bug report
about: Report a reproducible Standpoint failure
title: ""
---

<!-- Fill in every section. For an unavailable readback or contrast, explain why. -->

## Revision and environment

- Exact Standpoint commit:
- OS and version, CPU architecture, and desktop session (including X11 or Wayland):
- Install route (native release, wheel, or source build):

## Reproduction

List the steps from a clean session. Paste the redacted JSON from
`python3 -IB .github/standpoint_smoke.py` when the script is present at your
revision, or the exact MCP request and its matching response with private values
redacted. Preserve request IDs, operation names, and status or error codes.

## Expected and observed behavior

- Expected:
- Observed:

## Independent readback

Show how you checked the resulting state independently of the action reply.
Include the redacted output, such as a resulting file's digest after a save or a
fresh observation of the changed field.

## Contrast

Give the command or steps and result for a case that works on the same machine
or on the last known good commit. Include that commit if you used one.

## Suspected promise or transition

Name the step that failed and the corresponding [MAP.md](../../MAP.md) row if
known, such as `session_close` / EOF.

Share only redacted excerpts. Do not attach raw logs containing private data,
screenshots of private accounts, cookies, tokens, credentials, or home paths.
Use the [security policy](../../SECURITY.md) for suspected vulnerabilities.
