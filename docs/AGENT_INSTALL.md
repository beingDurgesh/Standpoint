# Install and use Standpoint as an AI agent

Install in a private prefix, connect your MCP client and verify an application effect through that client. Use an owned scratch file, private server environment and fresh browser profile. Access to an account profile requires explicit consent.

## Check the host and clone the source

Use Bash. Set `SOURCE` to the approved Standpoint repository location, `REVISION` to the selected ref, `PYTHON` to the absolute path of the system CPython interpreter, and `WHEELHOUSE` to the absolute path of the approved offline dependency wheels.

```bash
set -euo pipefail
umask 077
WORK=$(mktemp -d)
R="$WORK/source"
RELEASE="$WORK/release"
MCP_HOME="$WORK/home"
RUNS="$WORK/runs"
DISPLAY_RANGE=140-159
mkdir -m 700 "$MCP_HOME" "$MCP_HOME/.config" "$MCP_HOME/runtime" "$RUNS"

uname -sm
"$PYTHON" -IB --version
"$PYTHON" -IB -m pip --version
"$PYTHON" -IB -c 'import sysconfig; from pathlib import Path; header = Path(sysconfig.get_path("include"), "Python.h"); assert header.is_file(), header; print(header)'
rustc --version
cargo --version
cc --version
command -v git jq Xvfb xauth dbus-daemon dbus-run-session gdbus gedit
command -v google-chrome || command -v google-chrome-stable ||
  printf '%s\n' 'Packaged Chrome unavailable. Skip the browser example and combined smoke.' >&2
env -u DISPLAY -u WAYLAND_DISPLAY -u XAUTHORITY -u DBUS_SESSION_BUS_ADDRESS \
  HOME="$MCP_HOME" XDG_CONFIG_HOME="$MCP_HOME/.config" \
  XDG_RUNTIME_DIR="$MCP_HOME/runtime" \
  dbus-run-session -- gdbus call --session --dest org.a11y.Bus \
  --object-path /org/a11y/bus --method org.a11y.Bus.GetAddress
test -d "$WHEELHOUSE"

git clone -- "$SOURCE" "$R"
git -C "$R" checkout --detach "$REVISION"
REV=$(git -C "$R" rev-parse HEAD)
test -z "$(git -C "$R" status --porcelain --untracked-files=all)"
cd "$R"
cargo metadata --offline --locked --no-deps --format-version 1 |
  jq -er '.packages[].edition'
```

Source builds need supported CPython headers, the locked Rust workspace and its Cargo cache. The private AT-SPI query should return a `unix:` address. Report a missing prerequisite by name. [Runtime evidence](../MAP.md#promises)

## Bootstrap once

For a [published release](https://github.com/oguirado/Standpoint/releases), verify the assets before bootstrapping.

- `aarch64` uses `git verify-tag "$TAG"` with the maintainer's trusted key and `sha256sum --check --strict SHA256SUMS` in the asset directory.
- `x86_64` on Ubuntu 24.04 with CPython 3.12 uses `gh attestation verify SHA256SUMS-x86_64 --repo oguirado/Standpoint --signer-workflow oguirado/Standpoint/.github/workflows/release-x86_64.yml --source-digest "$REV"` and `sha256sum --check --strict SHA256SUMS-x86_64`. A patched Ubuntu system CPython can use the prebuilt assets when its dpkg checksum, mode, ABI and pinned dependency wheels match. Check `provenance.interpreter: distro_patch` and both interpreter digests.

Set `TAG` to the verified release tag and `REV` to its full commit. Verify that the checked-out or extracted installer source matches `REV`. Set `MANIFEST_SHA256` and `INSTALLER_SHA256` from trusted verified checksums for `runtime-manifest.json` and `standpoint-install`, or their published `-x86_64` names. Match the offline wheels and Python to the manifest. Set `RELEASE` to the local asset directory. When staging the x86_64 release, use the local names `runtime-manifest.json`, `standpoint-install` and `standpoint-viewer` and preserve verified modes.

```bash
PREFIX="$WORK/native"
PIP_FIND_LINKS="$WHEELHOUSE" "$R/install/linux/install.sh" bootstrap \
  --revision "$REV" --prefix "$PREFIX" --json --python "$PYTHON" \
  --release "$RELEASE" --manifest-sha256 "$MANIFEST_SHA256" \
  --installer-sha256 "$INSTALLER_SHA256" > "$WORK/bootstrap.json"
jq -e '.schema == "standpoint.bootstrap-receipt/v1" and .cleanup.owned_objects_absent' "$WORK/bootstrap.json"
```

For remote asset selection, replace `--release "$RELEASE"` with `--release-tag "$TAG"`. HTTP 404 for the manifest allows an unpinned tag to fall back to source from a clean checkout at `REV`. A present manifest requires both pins. For an offline source build, omit the release selector and both digest options and use a clean checkout at `REV` with the Cargo cache and approved wheelhouse. Use a fresh private prefix to select a different generation.

The receipt binds the release, generation, manifest and installer, doctor and MCP revision, saved bytes and cleanup. Register its `client` entry. If bootstrap fails, check the failing stage. Pin or handshake failure produces no receipt. A failed probe after installation can be retried against the same verified generation.

Release wheel copies must match the pinned byte count and SHA-256. Owner-only writable and read-only copies can have different modes from the manifest. The installer refuses group- or other-writable and setuid or setgid files with `artifact_mode` and reports the pinned and observed modes. Staged wheel copies use the pinned modes.

Bootstrap runs its gedit probe from a short private directory in `/tmp`. The client entry in the receipt uses its own private home beside the installation prefix. Task-free sessions and doctor place sockets that would exceed the Linux AF_UNIX limit in owner-only directories under `/tmp`. A path that still exceeds the limit is reported as `socket_path_too_long` with its byte count and the limit.

For a socket that fits in the runs tree, doctor reports `unsafe runs directory ancestor` with the offending mode before starting the resident. Choose a runs directory with trusted ancestors or make the affected ancestor owner-only (mode `0700`). If doctor reports `unsafe runs directory`, choose a runs directory owned by the current user with mode `0700`.

## Native install

To install manually, prepare a verified release using the build and manifest checks under [Locked offline wheel install](#locked-offline-wheel-install), or use a supplied release with both digests from its release owner. Set `INSTALLER` and `MANIFEST` to the release's `standpoint-install` and `runtime-manifest.json`.

```bash
PREFIX="$WORK/native"
"$R/install/linux/install.sh" native --installer "$INSTALLER" \
  --installer-sha256 "$INSTALLER_SHA256" -- install --prefix "$PREFIX" \
  --manifest "$MANIFEST" --manifest-sha256 "$MANIFEST_SHA256" \
  --python "$PYTHON" --wheelhouse "$WHEELHOUSE"
"$INSTALLER" verify --prefix "$PREFIX" --manifest "$MANIFEST" \
  --manifest-sha256 "$MANIFEST_SHA256" --python "$PYTHON"
APP=$(realpath -e "$PREFIX/current/app")
```

Use a fresh private prefix. Expect install and verify to report the same revision, generation and manifest digest. Use `"$APP/bin/standpoint"` as the absolute command in the [MCP client template](#connect-your-mcp-client).

## Locked offline wheel install

Build from the clean checkout with the Cargo cache and an offline NumPy and Pillow wheelhouse matching the interpreter and architecture.

```bash
cd "$R"
"$PYTHON" -IB install/linux/release.py --out "$RELEASE" --wheelhouse "$WHEELHOUSE" |
  tee "$WORK/release-build.json"
INSTALLER="$RELEASE/standpoint-install"
MANIFEST="$RELEASE/runtime-manifest.json"
INSTALLER_SHA256=$(jq -er '.installer_sha256' "$WORK/release-build.json")
MANIFEST_SHA256=$(jq -er '.manifest_sha256' "$WORK/release-build.json")
printf '%s  %s\n' "$MANIFEST_SHA256" "$MANIFEST" | sha256sum --check --strict
test "$(jq -er '.revision' "$MANIFEST")" = "$(git -C "$R" rev-parse HEAD)"
```

Use the recorded build pins. For supplied assets use the verified release pins above.

Save the verified manifest alongside the private venv so the installed runtime can check the extension and resident.

```bash
PIP_ROOT="$WORK/wheel"
WHEEL="$RELEASE/$(jq -er '.wheel.filename' "$MANIFEST")"
WHEEL_SHA256=$(jq -er '.wheel.row.sha256' "$MANIFEST")
printf '%s  %s\n' "$WHEEL_SHA256" "$WHEEL" | sha256sum --check --strict
[[ ! -e "$PIP_ROOT" && ! -L "$PIP_ROOT" ]]
mkdir -m 700 "$PIP_ROOT"
install -d -m 700 "$PIP_ROOT/runtime"
install -m 644 "$MANIFEST" "$PIP_ROOT/runtime/runtime-manifest.json"
PIP_APP="$PIP_ROOT/app"
"$PYTHON" -IB -m venv "$PIP_APP"
PIP_PYTHON="$PIP_APP/bin/python"
PIP_LOCK="$PIP_APP/runtime-wheels.lock"
jq -er '.dependencies[] |
  ((.filename | split("-") | .[0:2] | join("==")) + " --hash=sha256:" + .row.sha256)' \
  "$MANIFEST" > "$PIP_LOCK"
"$PIP_PYTHON" -IB -m pip --isolated --disable-pip-version-check install \
  --no-index --no-cache-dir --no-compile --only-binary=:all: --require-hashes \
  --find-links "$WHEELHOUSE" -r "$PIP_LOCK"
"$PIP_PYTHON" -IB -m pip --isolated --disable-pip-version-check install \
  --no-index --no-cache-dir --no-compile --no-deps "$WHEEL"
"$PIP_PYTHON" -IB -m pip --isolated check
SP=("$PIP_PYTHON" -IB -m standpoint)
HOST_BIN="$PIP_APP/bin/standpoint-host"
```

Require an `OK` wheel checksum and `No broken requirements found.`

## Check the wheel installation identity

Run outside the checkout with the private client environment.

```bash
(
  cd "$WORK"
  export HOME="$MCP_HOME" XDG_CONFIG_HOME="$MCP_HOME/.config"
  export XDG_RUNTIME_DIR="$MCP_HOME/runtime" STANDPOINT_DISPLAY_RANGE="$DISPLAY_RANGE"
  unset DISPLAY WAYLAND_DISPLAY XAUTHORITY DBUS_SESSION_BUS_ADDRESS
  "${SP[@]}" --help
  "${SP[@]}" tasks
  "${SP[@]}" doctor | tee "$WORK/doctor.json"
)
jq -e --arg revision "$(git -C "$R" rev-parse HEAD)" \
  '.runtime == "available" and .extension.revision == $revision' "$WORK/doctor.json"
```

Require the doctor check to print `true`. On failure, check the selected entry point, interpreter, ABI and manifest.

## Connect your MCP client

Register a stdio server named `standpoint` using the bootstrap receipt's absolute command, args and private environment. For clients that accept an `mcpServers` JSON object, extract the entry with this command.

```bash
jq '{mcpServers: {standpoint: .client}}' "$WORK/bootstrap.json"
```

For a manual wheel install, use this template. Set `command` to the absolute venv `bin/python` and prepend `["-IB", "-m", "standpoint"]` to `args`.

```json
{
  "command": "<absolute-path-to-installed-standpoint>",
  "args": ["mcp", "--runs", "<absolute-path-to-private-runs>"],
  "env": {
    "HOME": "<absolute-path-to-private-home>",
    "XDG_CONFIG_HOME": "<absolute-path-to-private-config>",
    "XDG_RUNTIME_DIR": "<absolute-path-to-private-runtime>",
    "STANDPOINT_DISPLAY_RANGE": "<first-display>-<last-display>"
  }
}
```

Register the command and environment in the client's local stdio configuration. Call `initialize` and `tools/list`. Compare `serverInfo.buildRevision` with the requested Git revision, receipt and `doctor` result. Require launch, open, observe, propose, verify and close tools. For handshake diagnosis, send these lines directly to the configured command.

```jsonl
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
```

## Verify a gedit save through MCP

Create an empty document and generate a fresh ASCII marker. Keep both values for the test.

```bash
DOCUMENT=$(mktemp "$WORK/gedit-XXXXXX.txt")
MARKER=$("$PYTHON" -IB -c 'import secrets; print(secrets.token_hex(12))')
```

Through your connected client, use a unique `request_id` and `dry_run: false` for each new operation. If the result is `ACCEPTED` or `HOLD` with `status: "pending"`, repeat the identical tool call with the original ID within a deadline. Use the returned tool envelope's `ok`, `code` and `result`.

1. Call `standpoint_launch_list` with `kind: "program"` and `query: "gedit"`. Open the discovered program using `standpoint_session_open` with `launch: {"kind":"program","argv":["gedit","<absolute-path-to-scratch-document>"]}`, `pace: {"min_interval_ms":0}` and `risk_ceiling: "preparar"`. Require `OK`, `result.state: "AGENT"` and an owned display in the chosen range.
2. Flatten the returned `result.context` into `standpoint_observe` arguments and request `include: ["targets"]`. Wait for a focused target offering `type`. Submit the decision below with `standpoint_propose` using the same context and the observation's ID as the outer `observation_id`. Require `SETTLED` and effect kind `visible-buffer-insert`.
3. With the proposal's original context, `observation_id` and returned `proposal_id`, call `standpoint_wait_verify`. Require the same `SETTLED` result and evidence, with `delivery.dispatch_count: 1`. Switch to the verified `next_context`.
4. Observe again until the current target advertises `key`. Submit a fresh decision with `action.kind: "key"`, `keysym: "ctrl+s"` and `text: null`. Use the new observation's ID in both places. Verify with `standpoint_wait_verify` as before and require effect kind `persisted-program-bytes`. Read the file independently using the command below.
5. Call `standpoint_session_close` with the latest verified context. Require `OK` and `result.state: "CLOSED"` before ending the MCP connection. If a check fails after opening, still close the owned session using the latest context.

```json
{
  "schema": "cu.action/v1",
  "observation": "<observation-id>",
  "action": {
    "kind": "type", "text": "<generated-marker>",
    "x": null, "y": null, "keysym": null, "ms": null,
    "element_id": null, "mark_id": null
  },
  "expectation": {"kind": "state_change", "region": null},
  "confidence": 1.0,
  "need_reasoning": null
}
```

```bash
"$PYTHON" -IB - "$DOCUMENT" "$MARKER" <<'PY'
from hashlib import sha256
from pathlib import Path
import sys

actual = Path(sys.argv[1]).read_bytes()
expected = sys.argv[2].encode("ascii")
if actual not in (expected, expected + b"\n"):
    raise SystemExit("saved bytes differ from the generated marker")
print(sha256(actual).hexdigest())
PY
```

Report the revision, install route, type/save and close statuses, saved-file SHA-256 and any unresolved failure. [Recovery and cleanup](RUNBOOK.md#refusals-and-stalled-calls)

## Open an owned browser session

Create an empty private inventory alongside `$RUNS` and resolve its absolute path.

```bash
mkdir -m 700 "$WORK/browser-inventory"
BROWSER_QUERY=$(realpath -e "$WORK/browser-inventory")
```

Call `standpoint_launch_list` with `kind: "browser"` and pass the expanded value of `$BROWSER_QUERY` as `query`. Expect `OK` and `profiles: []` on the packaged Chrome candidate with owned input. Omitted and name-only browser queries inspect the user's real Chrome profile directory. Use either form only with the user's explicit consent.

Open the selected executable with `standpoint_session_open` using the same `pace` and `risk_ceiling` as the editor. Set `launch.kind` to `"browser"`, `executable` to that candidate, `url` to `"about:blank"` and `profile` to `{"mode":"fresh"}`. Expect `AGENT` and `profile_mode: "fresh"`. Observe the frame with `include: ["image"]`. For a page you control, use its URL at launch, choose a current click target, verify focus, then type into the focused field and read the page value independently. Use a fresh observation per action and close with the latest context.

## Open an audited Program launcher

Use `standpoint_launch_list` with `kind: "program"` and the installed name `gnome-terminal`, `libreoffice` or `soffice`. Look for `resolution.launch_policy: "audited_launcher"` and open with `standpoint_session_open`, using the corresponding Program argv such as `["gnome-terminal"]` or `["soffice", "--writer"]`. The GNOME Terminal chain binds `gnome-terminal.real` and `gnome-terminal-server` on a private session bus. The LibreOffice chain binds `oosplash` and `soffice.bin` and uses a private Writer profile. Both chains have fixture evidence from real applications on private displays. Admission depends on the packaged launcher and interpreter matching the audit. Observe the owned window and use its advertised actions. Close with the latest context and require `CLOSED`.

The external `x86_64` audit read the expected GNOME Terminal output while the action returned `UNPROVED`. Independent installed verification of Terminal action settlement and LibreOffice Writer readback remains open. Check both the readback and the verification result for your run. [Audit #26](https://github.com/oguirado/Standpoint/issues/26)

## Open a prepared VM over headless serial

Supply a compatible hypervisor, kernel and initramfs. The guest must implement `standpoint-line/v1`, including the `SP-READY` handshake and nonce-bound input acknowledgements. This channel has fixture/test evidence. Installed qualification requires independently provisioned guest assets.

Controlled MCP fixtures cover both native QEMU profiles, serial replay and poweroff. They exercise a clean, reaped exit and stuck or nonzero exits that return `INPUT_UNCERTAIN`. Firecracker fixtures cover registration, missing-KVM refusal and cleanup. The earlier external `x86_64` audit used an adapted QEMU TCG route and reported `INPUT_UNCERTAIN` on Ctrl+D. It skipped Firecracker because KVM was unavailable. Independent installed qualification remains open for native `x86_64` QEMU serial and Firecracker. [#21](https://github.com/oguirado/Standpoint/issues/21)

Place an owner-private `standpoint.prepared-vm/v1` record under `$XDG_CONFIG_HOME/standpoint/vms`. Set `console` to `{"kind":"serial","protocol":"standpoint-line/v1"}` and use `readiness.kind: "serial_prompt"` with a positive `timeout_ms`. Use a supervised launch and pin the executable and each asset with its SHA-256 digest. Compute the record's `digest` with `standpoint.prepared_vm.record_digest`. Omit the viewer.

- For QEMU, supply an absolute `qemu-system-x86_64` or `qemu-system-aarch64` executable followed by `-accel` with `kvm` or `tcg`, then the `-kernel` and `-initrd` pairs with absolute asset paths. Standpoint selects `q35` with `ttyS0` for `x86_64` and `virt` with `ttyAMA0` for `aarch64`. Use `kvm` when the host and guest support it and the process can access `/dev/kvm`.
- For Firecracker, set `launch.backend: "firecracker"`, pass only the absolute executable in `launch.argv`, and set the absolute `launch.kernel` and `launch.initrd` paths. The host needs accessible KVM. Optional read-only drive images need matching asset pins. Optional TAP interfaces must already be configured on the host.

Call `standpoint_launch_list` with `kind: "vm"` and choose a candidate with `console_kind: "serial"`. Open with `launch.kind: "vm"`, its `preparation_id` and its revision as a string. Read the bounded `text_screen` and the advertised `serial_grammar` limitation. Use the current context for `type` and `key` actions. Verify command effects and read the guest output from a fresh observation.

At an empty prompt, Ctrl+D requests poweroff. A clean, reaped launcher yields `SETTLED` with a verified `guest-serial-poweroff` effect. The session then lists as `HOLD` until close. If delivery returns `INPUT_UNCERTAIN`, check guest liveness independently. Close with the latest lease context and check for `CLOSED` and proved removal.

## Run the broader installed smoke

Follow the [installed smoke procedure](../README.md#smoke-test) for Browser and Program parity, stale-input refusal and teardown. It uses Bubblewrap and the offline wheelhouse. Use [release qualification](RUNBOOK.md#release-qualification) to record the exact revision and artifact evidence.
