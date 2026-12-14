"""Open a dynamic Program through the resident's executable identity check."""

import json
import os
from dataclasses import dataclass
from functools import partial
from pathlib import Path


class LaunchUnavailable(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class ProgramActionRefused(Exception):
    """The editor adapter stopped before creating or sending a native proposal."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def resolve_program(argv):
    from standpoint import _native

    return json.loads(_native.resolve_program(argv))


_PROGRAM_REFUSALS = {
    "invalid_arguments": "LAUNCH_FAILED",
    "program_not_found": "LAUNCH_NOT_FOUND",
    "ambiguous_executable": "AMBIGUOUS_EXECUTABLE",
    "unsupported_launch_policy": "UNSUPPORTED_CAPABILITY",
    "executable_replaced": "EXECUTABLE_REPLACED",
    "unsupported_handoff": "UNSUPPORTED_HANDOFF",
    "launcher_exited": "LAUNCHER_EXITED",
    "window_unproved": "WINDOW_UNPROVED",
    "ambiguous_window": "AMBIGUOUS_WINDOW",
}

_RESIDENT_PROGRAM_REFUSALS = {
    "xvfb_unavailable",
    "display_not_ready",
    "invalid_display_lock",
    "display_unproved",
    "display_peer_mismatch",
    "xres_unavailable",
    "bus_unavailable",
    "bus_unproved",
    "host_stopping",
    "invalid_request",
    "invalid_client_list",
    "window_limit",
    "staging_exists",
}


@dataclass(frozen=True)
class ProgramDocument:
    path: Path
    title: str
    parent_identity: tuple[int, int]

    def matches(self, window):
        return (window is not None and not window.dialog
                and window.title in (self.title, "*" + self.title))

    def read(self):
        from standpoint.computer_use import _exchange_file_info, _exchange_file_read

        parent = self.path.parent
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(directory)
            if (info.st_dev, info.st_ino) != self.parent_identity:
                raise OSError("Program document directory changed")
            identity = _exchange_file_info(directory, self.path.name)
            data = _exchange_file_read(directory, self.path.name, identity)
            if not os.path.samestat(info, parent.lstat()):
                raise OSError("Program document directory changed")
            return data
        finally:
            os.close(directory)


def _execute_edit(client, run, observed, decision, identity, cancellation, *, document=None):
    from standpoint import computer_use as cu
    from standpoint.coordinator import Settlement
    from standpoint.observation import program_editable
    from standpoint.session import json_bytes, require

    meta = observed.metadata
    frame_id = meta["frame_id"]
    action = decision["action"]
    edit, _ = program_editable(observed.frame, meta)
    if cancellation.is_set():
        raise ProgramActionRefused("CANCELLED")
    require(decision["observation"] == observed.identity, "foreign Program decision")
    save = action["kind"] == "key" and (action["keysym"] or "").lower() == "ctrl+s"
    if (action["kind"] != "type" and not save or edit is None or not edit["focused"]
            or not save and edit["selection"] is not None
            or action["element_id"] not in (None, edit["element_id"])):
        raise ProgramActionRefused("UNSUPPORTED_CAPABILITY")
    expected_save = ()
    if save:
        if document is None or not document.matches(observed.window):
            raise ProgramActionRefused("UNSUPPORTED_CAPABILITY")
        try:
            before = document.read()
            before.decode("utf-8")
            buffer = edit["text"].encode("utf-8")
        except (OSError, ValueError) as error:
            raise ProgramActionRefused("UNSUPPORTED_CAPABILITY") from error
        if b"\r" in before or before.startswith(b"\xef\xbb\xbf"):
            raise ProgramActionRefused("UNSUPPORTED_CAPABILITY")
        expected_save = (buffer,) if buffer.endswith(b"\n") else (buffer, buffer + b"\n")
        if before in expected_save:
            raise ProgramActionRefused("UNSUPPORTED_CAPABILITY")
    # Bind the observed focus explicitly in the native proposal.
    native_action = dict(action, element_id=edit["element_id"])
    body = {"run": run, "proposal_id": identity, "host": meta["host"], "session": meta["session"],
            "frame": frame_id, "target": frame_id,
            "decision": dict(decision, observation=frame_id, action=native_action)}
    expected = cu._proposal_digest(json_bytes(body).decode(), "visual")
    trace = {}

    def persist(submitted):
        require(not cancellation.is_set(), "control observation was retired")
        if observed.persist_native is not None:
            observed.persist_native(submitted, expected)
        require(not cancellation.is_set(), "control observation was retired")

    try:
        terminal = cu.exchange_proposal(client, body, trace, persist, expected_digest=expected,
                                        compare_journal=False)
    except cu.UnsettledAction as error:
        error.trace = trace
        raise
    epoch = meta["control_epoch"] + int(terminal["status"] == "settled")
    return Settlement(epoch, native_reply=trace["reply"], native_body=body, issued_editable=edit,
                      expected_save=expected_save)


def open_program(allocation, argv):
    from standpoint import cli

    # The transport allocator also serves browser and existing test adapters. Its
    # native Program route uses the same custody and teardown methods as those callers.
    if not isinstance(allocation, cli._DynamicAllocation):
        return allocation.open(), None

    runtime = cli.admit_native_runtime(cli.ROOT, cli._host_binary(), selected_release=allocation.selected_release)
    try:
        image = json.loads(runtime.module.resolve_program(argv))
    except runtime.module.HostError as error:
        raise LaunchUnavailable(_PROGRAM_REFUSALS.get(error.code, "LAUNCH_FAILED")) from error

    allocation._claim()
    display, reservation = allocation.paths.enter_context(cli._reserve_display())
    allocation.display = display
    allocation.display_endpoint = f"display:{display[1:]}"
    info = os.fstat(reservation.fileno())
    allocation.resources["reservation"] = {"display": display, "dev": info.st_dev, "ino": info.st_ino}
    allocation._record("reservation.json", status="starting")
    allocation._check_paths()
    allocation.resources["host"] = host = {}
    client, _, allocation.incarnation = allocation.host.enter_context(
        cli._owned_host(allocation.run, runtime=runtime, display_reservation=(display, reservation), evidence=host))
    allocation._record("resident.json", status="starting")
    allocation._check_paths()
    allocation._check_reservation(reservation)

    request = {
        "run": allocation.run_id,
        "placement": {"kind": "new", "display": display, "screen": "1280x900x24"},
        "launch": {"kind": "argv", "argv": argv},
        "executable_identity": image,
    }
    try:
        session = cli._attempt_open(allocation.receipt, client.open_program, request, program=request)
    except runtime.module.HostError as error:
        if error.rc == cli.REFUSED and (
            cli._open_refused(error, program=request)
            or error.code in _PROGRAM_REFUSALS
            or error.code in _RESIDENT_PROGRAM_REFUSALS
        ):
            allocation.receipt["open_attempt"]["outcome"] = "refused"
            raise LaunchUnavailable(_PROGRAM_REFUSALS.get(error.code, "LAUNCH_FAILED")) from error
        raise
    allocation.session = session
    binding = cli._visual_session(session, allocation.incarnation, display, False, program=request)
    allocation.receipt["session"] = binding
    allocation.binding = binding
    window = binding["binding"]
    cli.require(binding.get("program_image") == {
        "image": image, "status": "witnessed", "pid": window["pid"], "start_time": window["start_time"],
    } and window["executable"] == image["path"], "unproved Program executable")
    allocation._check_reservation(reservation)
    allocation._surface_resources(binding)
    allocation._check_paths()
    allocation._record("allocation.json", status="open")
    document = None
    if Path(image["path"]).name == "gedit" and len(argv) == 2:
        path = Path(argv[1])
        if path.is_absolute():
            try:
                if path.resolve(strict=True) == path and path.is_file():
                    info = path.parent.stat()
                    # The title at launch may still be Untitled Document. Each
                    # publication must prove the requested file including its directory.
                    title = f"{path.name} ({path.parent}) - gedit"
                    document = ProgramDocument(path, title, (info.st_dev, info.st_ino))
            except OSError:
                pass
    allocation.program_document = document
    allocation.execute_decision = partial(_execute_edit, client, allocation.run_id, document=document)
    return session, image
