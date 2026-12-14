# Security policy

## Report a vulnerability privately

Open this repository's GitHub **Security** tab, choose **Advisories**, and
select **Report a vulnerability**. Use that private report for vulnerability
details and follow-up. Keep the reproduction out of public issues and pull
requests.

Include the affected commit, OS, architecture, desktop session, install route,
minimal reproduction, expected boundary, and observed effect. Include a
redacted MCP exchange or independent readback when available. Omit personal
data, raw logs with private data, private-account screenshots, credentials,
cookies, tokens, and home paths.

## Scope

- Input injected into a foreign window or an unowned display.
- An action escaping its owned session or crossing into another session.
- Exposure of credentials, cookies, or tokens.
- Cleanup failures that leave owned processes, windows, displays, or private
  profiles behind after a session ends.

Session controls observe and send input only on displays they own. Standpoint
does not inspect or extract browser credentials, cookies, or tokens. An
explicitly requested private browser profile clone can copy credential stores
as opaque files for the browser to use. Treat any disclosure of their contents
as a vulnerability.
