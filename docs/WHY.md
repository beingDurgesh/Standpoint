# Why use Standpoint?

Standpoint gives an AI assistant an MCP interface to real Linux applications. The assistant can discover installed programs and browsers, open owned sessions on private displays, observe them, and propose actions against the state it just observed. A separate MCP route can observe and submit guest input to a provisioned VNC or SPICE console.

Use it when the task depends on a visible application state. Installed runs have witnessed ASCII text insertion in gedit, field focus and text replacement in an owned Chrome session, and refusal of input based on a stale frame. The VM route binds input to a live guest frame and checks for a changed region, with installed guest effect proof still pending. [Truth map](../MAP.md#promises)

## What the assistant can check

- **Session custody.** Open returns a context bound to the session, its display and control authority. Keep that context with the session it came from. Closing the session or ending its owning MCP stream requests cleanup, and a cleanup failure is reported explicitly.
- **Evidence of effect.** A Program edit checks the focused object, visible text and caret. An owned Chrome action checks the target or field state. For a page you control, read its value independently of the action reply. Use the verification result to distinguish settlement, refusal and uncertain delivery.
- **Stale input and replay.** Once an observation is spent or its target changes, get a fresh observation before submitting another action. Reuse an identical request to retrieve its result after a lost reply. Uncertain delivery can fence further input. [Implementation and evidence](../MAP.md#edges)

Standpoint is for people who want their AI assistant to work through visible Linux applications, and for developers who need to trace a reported action to the state change the system actually checks. Ask your assistant to install and connect Standpoint. It can verify the connection with a disposable editor buffer, then work in an owned browser session on a page you control. [Agent installation](AGENT_INSTALL.md) · [MCP runbook](RUNBOOK.md)

## Current limits

Owned Chrome is the demonstrated browser input route. Generic browser launches can expose a private profile without owned input, and signed-in Chrome actions have no installed witness in the truth map. For programs, use the actions advertised by the current observation. The truth map records gedit ASCII insertion as witnessed and leaves broader behavior to the relevant implementation and tests. VM support here is for a provisioned saved console. Prepared VM launch refuses, and the task-free MCP path has no demonstrated human takeover and return workflow. [Limits and open findings](../MAP.md#findings)
