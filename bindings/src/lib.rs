mod grounding;

use pyo3::{exceptions::PyValueError, ffi, prelude::*, types::PyInt};
use standpoint_engine::{
    Fault,
    authority::Operation,
    budget::{Kind, RequestBudget},
    environment, frame,
    ipc::{self, Credit, Received},
    vision::{BoxPx, OcrBudget, Raster, VisualMarks},
    vm::endpoint,
};
use std::{
    ffi::c_int,
    path::PathBuf,
    sync::{Arc, OnceLock},
    thread,
    time::Instant,
};

pyo3::create_exception!(_native, HostError, PyValueError);

fn error(e: Fault) -> PyErr {
    Python::attach(|py| {
        let err = HostError::new_err((e.rc, e.code.clone(), e.detail.clone()));
        let value = err.value(py);
        let attributes = value
            .setattr("rc", e.rc)
            .and_then(|_| value.setattr("code", e.code))
            .and_then(|_| value.setattr("detail", e.detail));
        attributes.err().unwrap_or(err)
    })
}
/// A request the caller shaped wrongly is refused like one the resident refused, never raised raw.
fn decoded<T>(value: Result<T, pythonize::PythonizeError>, code: &str) -> PyResult<T> {
    value.map_err(|e| {
        error(Fault {
            code: code.into(),
            detail: e.to_string(),
            rc: 2,
        })
    })
}
#[pyclass(frozen, module = "standpoint._native")]
struct Client {
    socket: PathBuf,
    pin: Option<ipc::PeerPin>,
}

/// One negotiated attempt. Bind this object to the original MCP call before
/// executing. Interrupts can run on a different Python thread during IPC.
#[pyclass(frozen, module = "standpoint._native")]
struct RunCall {
    call: ipc::RunCall,
    measurements: OnceLock<String>,
}

#[pymethods]
impl RunCall {
    /// Return only the closed run reply, including its validated timing.
    fn execute(&self, py: Python<'_>) -> PyResult<String> {
        let result = py.detach(|| self.call.execute()).map_err(error)?;
        let _ = self.measurements.set(result.measurements.to_string());
        serde_json::to_string(&result.reply).map_err(|e| error(e.into()))
    }

    /// Attempt timings and passive verdicts, separate from settlement.
    #[getter]
    fn measurements(&self) -> Option<&str> {
        self.measurements.get().map(String::as_str)
    }

    fn cancel(&self, py: Python<'_>) {
        py.detach(|| self.call.cancel())
    }

    fn disconnect(&self, py: Python<'_>) {
        py.detach(|| self.call.disconnect())
    }
}

/// No file descriptor crosses this boundary. In particular a Python
/// observation cannot read the PTY or mint a new native context itself.
#[pyclass(frozen, module = "standpoint._native")]
struct SerialSession(Arc<ipc::SerialSession>);

#[pymethods]
impl SerialSession {
    #[new]
    fn new(
        py: Python<'_>,
        home: PathBuf,
        id: &str,
        revision: u64,
        pin: &str,
        ingress_ns: u64,
    ) -> PyResult<Self> {
        let owner = py
            .detach(|| ipc::SerialSession::reserve(&home, id, revision, pin, ingress_ns))
            .map_err(error)?;
        Ok(Self(Arc::new(owner)))
    }

    fn start(&self, py: Python<'_>) -> PyResult<String> {
        py.detach(|| self.0.start())
            .map(|v| v.to_string())
            .map_err(error)
    }

    fn bind(&self, py: Python<'_>, directory: PathBuf) -> PyResult<String> {
        py.detach(|| self.0.bind(&directory))
            .map(|v| v.to_string())
            .map_err(error)
    }

    fn status(&self, py: Python<'_>, generation: &str) -> PyResult<u64> {
        py.detach(|| self.0.status(generation)).map_err(error)
    }

    fn snapshot(&self, py: Python<'_>) -> PyResult<String> {
        py.detach(|| self.0.snapshot())
            .map(|v| v.to_string())
            .map_err(error)
    }

    fn cancel(&self, py: Python<'_>, context: &str) -> PyResult<()> {
        py.detach(|| self.0.retire(context)).map_err(error)
    }

    #[pyo3(signature = (generation, body, *, ingress_ns))]
    fn negotiate_run(
        &self,
        py: Python<'_>,
        generation: &str,
        body: &str,
        ingress_ns: u64,
    ) -> PyResult<RunCall> {
        let call = py
            .detach(|| self.0.negotiate(generation, body.as_bytes(), ingress_ns))
            .map_err(error)?;
        Ok(RunCall {
            call,
            measurements: OnceLock::new(),
        })
    }

    fn effect(&self, py: Python<'_>) -> PyResult<String> {
        py.detach(|| self.0.effect())
            .map(|v| v.to_string())
            .map_err(error)
    }

    fn stop(&self, py: Python<'_>) {
        py.detach(|| self.0.stop())
    }

    fn close(&self, py: Python<'_>) -> PyResult<String> {
        py.detach(|| self.0.close())
            .map(|v| v.to_string())
            .map_err(error)
    }
}

#[pyclass(frozen, module = "standpoint._native")]
struct ProposalCall(ipc::ProposalCall);

#[pymethods]
impl ProposalCall {
    fn execute(&self, py: Python<'_>) -> PyResult<String> {
        let reply = py.detach(|| self.0.execute()).map_err(error)?;
        Ok(reply.to_string())
    }

    fn cancel(&self, py: Python<'_>) {
        py.detach(|| self.0.cancel())
    }

    fn disconnect(&self, py: Python<'_>) {
        py.detach(|| self.0.disconnect())
    }
}

#[pyclass(frozen, name = "RequestBudget", module = "standpoint._native")]
struct NativeBudget(RequestBudget);

#[pyclass(frozen, name = "OcrBudget", module = "standpoint._native")]
struct NativeOcrBudget(OcrBudget);

fn timeout_value(value: Option<&Bound<'_, PyAny>>) -> PyResult<Option<u32>> {
    value
        .map(|value| {
            if value.is_exact_instance_of::<PyInt>()
                && let Ok(timeout) = value.extract()
            {
                return Ok(timeout);
            }
            Err(error(Fault::refuse("invalid_timeout_ms")))
        })
        .transpose()
}

#[pymethods]
impl NativeBudget {
    #[new]
    fn new(py: Python<'_>) -> Self {
        Self(py.detach(|| RequestBudget::current(Kind::Ordinary)))
    }

    /// Keep one object for the lifetime of a request and its response waits.
    #[pyo3(signature = (timeout_ms=None))]
    fn report<'py>(
        &self,
        py: Python<'py>,
        timeout_ms: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let report = self
            .0
            .report(timeout_value(timeout_ms)?, None)
            .map_err(error)?;
        Ok(pythonize::pythonize(py, &report)?)
    }

    #[pyo3(signature = (timeout_ms=None))]
    fn wait_slice_ms(&self, timeout_ms: Option<&Bound<'_, PyAny>>) -> PyResult<u64> {
        let end = self
            .0
            .response_deadline(timeout_value(timeout_ms)?)
            .map_err(error)?;
        Ok(self.0.wait_slice(end).as_millis() as u64)
    }
}
#[pyclass(frozen, module = "standpoint._native")]
struct Frame {
    #[pyo3(get)]
    metadata: String,
    descriptor: frame::Frame,
    bytes: Vec<u8>,
    marks: OnceLock<VisualMarks>,
    credit: Option<Credit>,
    capture_socket: Option<PathBuf>,
    capture_pin: Option<ipc::PeerPin>,
}
impl Frame {
    fn from_received(r: Received) -> PyResult<Self> {
        Ok(Self {
            metadata: r.result.to_string(),
            descriptor: r
                .frame
                .ok_or_else(|| error(Fault::refuse("invalid_frame")))?,
            bytes: r.bytes,
            marks: OnceLock::new(),
            capture_socket: None,
            capture_pin: None,
            credit: Some(
                r.credit
                    .ok_or_else(|| error(Fault::refuse("missing_credit")))?,
            ),
        })
    }

    fn raster(&self) -> PyResult<Raster<'_>> {
        Raster::new(&self.descriptor, &self.bytes).map_err(error)
    }

    fn visual_marks(&self, raster: &Raster<'_>) -> &VisualMarks {
        self.marks.get_or_init(|| raster.marks())
    }

    fn bounded_mark_labels<'py>(
        &self,
        py: Python<'py>,
        raster: &Raster<'_>,
        indices: Option<&[usize]>,
        languages: Option<Vec<String>>,
        budget: Option<&NativeOcrBudget>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let languages = languages
            .as_ref()
            .map(|ids| ids.iter().map(String::as_str).collect::<Vec<_>>());
        let inventory = py
            .detach(|| {
                let budget = budget.map_or_else(|| OcrBudget::current(None), |budget| budget.0);
                raster.label_mark_indices_bounded(
                    self.visual_marks(raster),
                    indices,
                    languages.as_deref(),
                    budget,
                )
            })
            .map_err(error)?;
        Ok(pythonize::pythonize(py, &inventory)?)
    }
}
fn crop_box(value: &Bound<'_, PyAny>) -> PyResult<BoxPx> {
    value
        .extract()
        .map_err(|_| error(Fault::refuse("invalid_crop")))
}
#[pymethods]
impl Frame {
    /// Return the frame-bound Program accessibility witness as JSON.
    ///
    /// `ax_readiness` describes the receiver. The existing `status` field
    /// describes the editable alone. Pending witnesses include `next_action`
    /// and carry no actionable AX targets.
    /// `click_budget_omitted` and `click_budget_omitted_count` report witnessed
    /// exclusions at the native click array's byte limit.
    /// `deadline_ns` is the parent's absolute `CLOCK_MONOTONIC` deadline.
    #[pyo3(signature = (*, deadline_ns=None))]
    fn program_editable(&self, py: Python<'_>, deadline_ns: Option<u64>) -> PyResult<String> {
        let socket = self
            .capture_socket
            .as_ref()
            .ok_or_else(|| error(Fault::refuse("invalid_frame")))?;
        let op = Operation::ProgramEditable {
            session: self.descriptor.session.clone(),
            frame: self.descriptor.frame_id.clone(),
        };
        let received = py
            .detach(|| match deadline_ns {
                None => ipc::call_pinned(socket, op, self.capture_pin),
                Some(end) => ipc::call_pinned_within(socket, op, self.capture_pin, end),
            })
            .map_err(error)?;
        Ok(received.result.to_string())
    }

    #[pyo3(signature = (previous=None))]
    fn describe<'py>(
        &self,
        py: Python<'py>,
        previous: Option<&Frame>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let current = self.raster()?;
        let previous = previous.map(Frame::raster).transpose()?;
        let projection = py.detach(|| current.describe(previous)).map_err(error)?;
        Ok(pythonize::pythonize(py, &projection)?)
    }

    /// Share the caller's monotonic expiry across this frame's OCR reads.
    fn ocr_budget(&self, py: Python<'_>, expires_ns: u64) -> NativeOcrBudget {
        NativeOcrBudget(py.detach(|| OcrBudget::current(Some(expires_ns))))
    }

    /// Project deterministic visual candidates, optionally with untrusted OCR labels.
    #[pyo3(signature = (*, include_ocr=false, languages=None, budget=None))]
    fn marks<'py>(
        &self,
        py: Python<'py>,
        include_ocr: bool,
        languages: Option<Vec<String>>,
        budget: Option<&NativeOcrBudget>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let raster = self.raster()?;
        if include_ocr {
            return self.bounded_mark_labels(py, &raster, None, languages, budget);
        }
        let inventory = py.detach(|| self.visual_marks(&raster));
        Ok(pythonize::pythonize(py, inventory)?)
    }

    /// Label selected indices of the cached inventory in one bounded OCR batch.
    #[pyo3(signature = (indices, *, languages=None, budget=None))]
    fn _label_marks<'py>(
        &self,
        py: Python<'py>,
        indices: Vec<usize>,
        languages: Option<Vec<String>>,
        budget: Option<&NativeOcrBudget>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.bounded_mark_labels(py, &self.raster()?, Some(&indices), languages, budget)
    }

    /// Return the retained center of a visual mark issued for this frame.
    fn resolve_mark(&self, py: Python<'_>, id: &str) -> PyResult<(usize, usize)> {
        let raster = self.raster()?;
        py.detach(|| self.visual_marks(&raster).resolve(id))
            .map_err(error)
    }

    /// Encode the full frame or an explicit (x, y, width, height) crop.
    #[pyo3(signature = (r#box=None))]
    fn encode_png<'py>(
        &self,
        py: Python<'py>,
        r#box: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, pyo3::types::PyBytes>> {
        let crop = self
            .raster()?
            .crop(r#box.map(crop_box).transpose()?)
            .map_err(error)?;
        let bytes = py.detach(|| crop.png()).map_err(error)?;
        Ok(pyo3::types::PyBytes::new(py, &bytes))
    }

    /// Read text from the required (x, y, width, height) crop.
    #[pyo3(signature = (r#box, *, languages=None, budget=None))]
    fn ocr(
        &self,
        py: Python<'_>,
        r#box: &Bound<'_, PyAny>,
        languages: Option<Vec<String>>,
        budget: Option<&NativeOcrBudget>,
    ) -> PyResult<String> {
        let crop = self.raster()?.crop(Some(crop_box(r#box)?)).map_err(error)?;
        let languages = languages
            .as_ref()
            .map(|ids| ids.iter().map(String::as_str).collect::<Vec<_>>());
        py.detach(|| {
            let budget = budget.map_or_else(|| OcrBudget::current(None), |budget| budget.0);
            crop.ocr_bounded(languages.as_deref(), budget)
        })
        .map_err(error)
    }

    /// Read sparse text and crop-local line boxes from an explicit (x, y, width, height) crop.
    #[pyo3(signature = (r#box, *, languages=None, budget=None))]
    fn ocr_blocks(
        &self,
        py: Python<'_>,
        r#box: &Bound<'_, PyAny>,
        languages: Option<Vec<String>>,
        budget: Option<&NativeOcrBudget>,
    ) -> PyResult<(String, Vec<(String, BoxPx)>)> {
        let crop = self.raster()?.crop(Some(crop_box(r#box)?)).map_err(error)?;
        let languages = languages
            .as_ref()
            .map(|ids| ids.iter().map(String::as_str).collect::<Vec<_>>());
        py.detach(|| {
            let budget = budget.map_or_else(|| OcrBudget::current(None), |budget| budget.0);
            crop.ocr_blocks_bounded(languages.as_deref(), budget)
        })
        .map_err(error)
    }

    unsafe fn __getbuffer__(
        slf: Bound<'_, Self>,
        view: *mut ffi::Py_buffer,
        flags: c_int,
    ) -> PyResult<()> {
        let owner = slf.get();
        // FillInfo takes a strong reference to this frozen exporter, which owns the allocation.
        let rc = unsafe {
            ffi::PyBuffer_FillInfo(
                view,
                slf.as_ptr(),
                owner.bytes.as_ptr().cast_mut().cast(),
                isize::try_from(owner.bytes.len())
                    .map_err(|_| error(Fault::refuse("invalid_extent")))?,
                1,
                flags,
            )
        };
        if rc < 0 {
            Err(PyErr::fetch(slf.py()))
        } else {
            Ok(())
        }
    }
}
impl Drop for Frame {
    fn drop(&mut self) {
        if let Some(credit) = self.credit.take() {
            let _ = Python::try_attach(|py| py.detach(move || credit.release()));
        }
    }
}
#[pyclass(frozen, module = "standpoint._native")]
struct Session {
    pin: Option<ipc::PeerPin>,
    socket: PathBuf,
    #[pyo3(get)]
    id: String,
    #[pyo3(get)]
    metadata: Option<String>,
}

impl Client {
    fn endpoint_request(
        &self,
        py: Python<'_>,
        host: String,
        command: endpoint::Operation,
    ) -> PyResult<Received> {
        let pin = self
            .pin
            .ok_or_else(|| error(Fault::refuse("peer_pin_required")))?;
        py.detach(|| ipc::endpoint_call(&self.socket, pin, &endpoint::Request { host, command }))
            .map_err(error)
    }

    fn bind(&self, py: Python<'_>, op: Operation) -> PyResult<Session> {
        let r = py
            .detach(|| ipc::call_pinned(&self.socket, op, self.pin))
            .map_err(error)?;
        let id = r.result["session"]
            .as_str()
            .ok_or_else(|| error(Fault::refuse("invalid_binding")))?;
        let mut session = self.session(id.to_owned())?;
        session.metadata = Some(r.result.to_string());
        Ok(session)
    }
}
#[pymethods]
impl Client {
    #[new]
    #[pyo3(signature=(socket, *, peer=None))]
    fn new(socket: PathBuf, peer: Option<(u64, u64, u32, u64)>) -> Self {
        Self {
            socket,
            pin: peer.map(|(device, inode, pid, start)| ipc::PeerPin {
                device,
                inode,
                pid,
                start,
            }),
        }
    }
    #[staticmethod]
    fn connect_endpoint(py: Python<'_>, socket: PathBuf) -> PyResult<Self> {
        let pin = py.detach(|| ipc::pin_peer(&socket)).map_err(error)?;
        Ok(Self {
            socket,
            pin: Some(pin),
        })
    }

    fn endpoint(
        &self,
        py: Python<'_>,
        host: String,
        command: &Bound<'_, PyAny>,
    ) -> PyResult<String> {
        let command = decoded(pythonize::depythonize(command), "invalid_endpoint_request")?;
        Ok(self.endpoint_request(py, host, command)?.result.to_string())
    }

    fn endpoint_frame(
        &self,
        py: Python<'_>,
        host: String,
        selector: &Bound<'_, PyAny>,
        session: String,
    ) -> PyResult<Frame> {
        Frame::from_received(self.endpoint_request(
            py,
            host,
            endpoint::Operation::Observe {
                selector: decoded(pythonize::depythonize(selector), "invalid_endpoint_request")?,
                session,
            },
        )?)
    }

    fn endpoint_proposal(
        &self,
        py: Python<'_>,
        host: String,
        selector: &Bound<'_, PyAny>,
        session: &str,
        body: &str,
        rejoin: bool,
    ) -> PyResult<String> {
        let proposal = standpoint_engine::action::Proposal::decode(body).map_err(error)?;
        if proposal.session != session {
            return Err(error(Fault::refuse("foreign_endpoint_binding")));
        }
        Ok(self
            .endpoint_request(
                py,
                host,
                endpoint::Operation::Submit {
                    selector: decoded(
                        pythonize::depythonize(selector),
                        "invalid_endpoint_request",
                    )?,
                    proposal,
                    rejoin,
                },
            )?
            .result
            .to_string())
    }

    fn verify_peer(&self, py: Python<'_>) -> PyResult<String> {
        py.detach(|| ipc::identify(&self.socket, self.pin))
            .map_err(error)
    }

    fn run_capabilities(&self, py: Python<'_>, host: &str) -> PyResult<String> {
        let pin = self
            .pin
            .ok_or_else(|| error(Fault::refuse("peer_pin_required")))?;
        py.detach(|| ipc::pinned_run_capabilities(&self.socket, pin, host))
            .map(|caps| caps.to_string())
            .map_err(error)
    }

    /// Read the resident's own snapshot and admission telemetry from the pinned peer.
    fn request_budget<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let identity = py
            .detach(|| ipc::identity(&self.socket, self.pin))
            .map_err(error)?;
        Ok(pythonize::pythonize(py, &identity["request_budget"])?)
    }
    fn session(&self, id: String) -> PyResult<Session> {
        if id.len() != 48 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(error(Fault::refuse("invalid_session")));
        }
        Ok(Session {
            pin: self.pin,
            socket: self.socket.clone(),
            id,
            metadata: None,
        })
    }
    fn open(&self, py: Python<'_>, display: String, seed: String) -> PyResult<Session> {
        self.bind(py, Operation::Open { display, seed })
    }
    #[pyo3(signature = (app=None, user_data_dir=None))]
    fn profiles(
        &self,
        py: Python<'_>,
        app: Option<String>,
        user_data_dir: Option<PathBuf>,
    ) -> PyResult<String> {
        let r = py
            .detach(|| {
                ipc::call_pinned(
                    &self.socket,
                    Operation::Profiles { app, user_data_dir },
                    self.pin,
                )
            })
            .map_err(error)?;
        Ok(r.result.to_string())
    }
    fn profile_open(&self, py: Python<'_>, request: &Bound<'_, PyAny>) -> PyResult<Session> {
        self.bind(
            py,
            Operation::ProfileOpen(decoded(
                pythonize::depythonize(request),
                "invalid_arguments",
            )?),
        )
    }
    #[pyo3(signature=(run, display, seed, *, visual=false))]
    fn open_act(
        &self,
        py: Python<'_>,
        run: String,
        display: String,
        seed: String,
        visual: bool,
    ) -> PyResult<Session> {
        self.bind(
            py,
            Operation::OpenAct {
                run,
                display,
                seed,
                visual,
            },
        )
    }
    fn open_fixture(
        &self,
        py: Python<'_>,
        run: String,
        display: String,
        url: String,
        title: String,
    ) -> PyResult<Session> {
        self.bind(
            py,
            Operation::OpenFixture {
                run,
                display,
                url,
                title,
            },
        )
    }
    fn open_program(&self, py: Python<'_>, request: &Bound<'_, PyAny>) -> PyResult<Session> {
        self.bind(
            py,
            Operation::OpenProgram(decoded(
                pythonize::depythonize(request),
                "invalid_arguments",
            )?),
        )
    }
    fn open_owned_browser(&self, py: Python<'_>, request: &Bound<'_, PyAny>) -> PyResult<Session> {
        self.bind(
            py,
            Operation::OpenOwnedBrowser(decoded(
                pythonize::depythonize(request),
                "invalid_arguments",
            )?),
        )
    }
    fn proposal(&self, py: Python<'_>, body: &str, rejoin: bool) -> PyResult<String> {
        let proposal = standpoint_engine::action::Proposal::decode(body).map_err(error)?;
        let op = if rejoin {
            Operation::Rejoin { proposal }
        } else {
            Operation::Propose { proposal }
        };
        let result = py
            .detach(|| ipc::call_pinned(&self.socket, op, self.pin))
            .map_err(error)?;
        Ok(result.result.to_string())
    }
    fn proposal_control(&self, py: Python<'_>, body: &str) -> PyResult<ProposalCall> {
        let pin = self
            .pin
            .ok_or_else(|| error(Fault::refuse("peer_pin_required")))?;
        let proposal = standpoint_engine::action::Proposal::decode(body).map_err(error)?;
        py.detach(|| ipc::ProposalCall::connect(&self.socket, pin, proposal))
            .map(ProposalCall)
            .map_err(error)
    }
    #[pyo3(signature=(display, xauthority, xid, pid, start_time, browser=None, ax=None))]
    #[allow(clippy::too_many_arguments)]
    fn attach(
        &self,
        py: Python<'_>,
        display: String,
        xauthority: PathBuf,
        xid: u32,
        pid: u32,
        start_time: u64,
        browser: Option<&Bound<'_, PyAny>>,
        ax: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Session> {
        self.bind(
            py,
            Operation::Attach {
                display,
                xauthority,
                xid,
                pid,
                start_time,
                ax: ax.map(|v| pythonize::depythonize(v)).transpose()?,
                browser: browser
                    .map(|value| pythonize::depythonize(value))
                    .transpose()?,
            },
        )
    }
}
impl Session {
    fn request(&self, py: Python<'_>, op: Operation) -> PyResult<Received> {
        py.detach(|| ipc::call_pinned(&self.socket, op, self.pin))
            .map_err(error)
    }
    fn control(&self, py: Python<'_>, op: Operation) -> PyResult<String> {
        Ok(self.request(py, op)?.result.to_string())
    }

    fn editor_input(&self, py: Python<'_>, operation: impl Fn() -> Operation) -> PyResult<String> {
        let budget = py.detach(|| RequestBudget::current(Kind::Ordinary));
        let retry_end =
            (Instant::now() + std::time::Duration::from_secs(1)).min(budget.ipc_deadline());
        let mut attempt = 0;
        loop {
            let request = operation();
            let busy = match py
                .detach(|| ipc::call_pinned_with_budget(&self.socket, request, self.pin, &budget))
            {
                Ok(reply) => return Ok(reply.result.to_string()),
                Err(fault)
                    if self.pin.is_some() && fault.rc == 2 && fault.code == "session_busy" =>
                {
                    fault
                }
                Err(fault) => return Err(error(fault)),
            };
            // The pinned resident refused before reaching Binding::act. Keep the same grant.
            py.check_signals()?;
            let backoff = RequestBudget::backoff(attempt);
            if retry_end.saturating_duration_since(Instant::now()) <= backoff {
                return Err(error(busy));
            }
            attempt += 1;
            py.detach(|| thread::sleep(backoff));
            py.check_signals()?;
            if Instant::now() >= retry_end {
                return Err(error(busy));
            }
        }
    }
}
#[pymethods]
impl Session {
    /// Negotiate execute or ID-only rejoin without issuing input. For execute,
    /// keep the captured Frame alive and use its frame_id as the native context.
    #[pyo3(signature = (host, body, *, ingress_ns=None))]
    fn negotiate_run(
        &self,
        py: Python<'_>,
        host: &str,
        body: &str,
        ingress_ns: Option<u64>,
    ) -> PyResult<RunCall> {
        let pin = self
            .pin
            .ok_or_else(|| error(Fault::refuse("peer_pin_required")))?;
        let call = py
            .detach(|| {
                ipc::RunCall::connect(
                    &self.socket,
                    pin,
                    host,
                    &self.id,
                    body.as_bytes(),
                    ingress_ns,
                )
            })
            .map_err(error)?;
        Ok(RunCall {
            call,
            measurements: OnceLock::new(),
        })
    }

    fn focus_program(&self, py: Python<'_>, host: String, control_epoch: u64) -> PyResult<String> {
        self.control(
            py,
            Operation::FocusProgram {
                session: self.id.clone(),
                host,
                control_epoch,
            },
        )
    }
    fn program_window(&self, py: Python<'_>, frame: String) -> PyResult<String> {
        self.control(
            py,
            Operation::ProgramWindow {
                session: self.id.clone(),
                frame,
            },
        )
    }
    fn status(&self, py: Python<'_>) -> PyResult<String> {
        self.control(
            py,
            Operation::ViewStatus {
                session: self.id.clone(),
            },
        )
    }
    /// `deadline_ns` is the parent's absolute `CLOCK_MONOTONIC` deadline. The
    /// capture refuses once it is spent and otherwise ends with it.
    #[pyo3(signature = (*, deadline_ns=None))]
    fn capture(&self, py: Python<'_>, deadline_ns: Option<u64>) -> PyResult<Frame> {
        let op = Operation::Capture {
            session: self.id.clone(),
        };
        let r = match deadline_ns {
            None => self.request(py, op)?,
            Some(end) => py
                .detach(|| ipc::call_pinned_within(&self.socket, op, self.pin, end))
                .map_err(error)?,
        };
        let mut frame = Frame::from_received(r)?;
        frame.capture_socket = Some(self.socket.clone());
        frame.capture_pin = self.pin;
        Ok(frame)
    }
    #[pyo3(signature=(frame, text_of=None, text_container=None))]
    fn elements(
        &self,
        py: Python<'_>,
        frame: u64,
        text_of: Option<String>,
        text_container: Option<String>,
    ) -> PyResult<String> {
        self.control(
            py,
            Operation::Elements {
                session: self.id.clone(),
                frame,
                text_of,
                text_container,
            },
        )
    }
    fn storage(&self, py: Python<'_>, frame: u64, key: String) -> PyResult<String> {
        self.control(
            py,
            Operation::Storage {
                session: self.id.clone(),
                frame,
                key,
            },
        )
    }
    fn observe_checkbox(&self, py: Python<'_>) -> PyResult<String> {
        self.control(
            py,
            Operation::ObserveCheckbox {
                session: self.id.clone(),
            },
        )
    }
    fn observe_profile(&self, py: Python<'_>) -> PyResult<String> {
        self.control(
            py,
            Operation::ObserveProfile {
                session: self.id.clone(),
            },
        )
    }
    fn browser_observe(&self, py: Python<'_>, frame: String) -> PyResult<String> {
        self.control(
            py,
            Operation::BrowserObserve {
                session: self.id.clone(),
                frame,
            },
        )
    }
    #[pyo3(signature=(frame, container=None, page=1))]
    fn browser_text(
        &self,
        py: Python<'_>,
        frame: String,
        container: Option<String>,
        page: usize,
    ) -> PyResult<String> {
        self.control(
            py,
            Operation::BrowserText {
                session: self.id.clone(),
                frame,
                container,
                page,
            },
        )
    }
    fn browser_input(
        &self,
        py: Python<'_>,
        frame: String,
        action: &Bound<'_, PyAny>,
    ) -> PyResult<String> {
        self.control(
            py,
            Operation::BrowserInput {
                session: self.id.clone(),
                frame,
                input: decoded(pythonize::depythonize(action), "invalid_arguments")?,
            },
        )
    }
    fn observe_link(&self, py: Python<'_>) -> PyResult<String> {
        self.control(
            py,
            Operation::ObserveLink {
                session: self.id.clone(),
            },
        )
    }
    fn issue(&self, py: Python<'_>, frame: String) -> PyResult<String> {
        self.control(
            py,
            Operation::Issue {
                session: self.id.clone(),
                frame,
            },
        )
    }
    fn type_text(&self, py: Python<'_>, frame: String, text: String) -> PyResult<String> {
        self.editor_input(py, || Operation::Type {
            session: self.id.clone(),
            frame: frame.clone(),
            text: text.clone(),
        })
    }
    fn key(&self, py: Python<'_>, frame: String, chord: String) -> PyResult<String> {
        self.editor_input(py, || Operation::Key {
            session: self.id.clone(),
            frame: frame.clone(),
            chord: chord.clone(),
        })
    }
    fn cancel(&self, py: Python<'_>, frame: String) -> PyResult<String> {
        self.control(
            py,
            Operation::Cancel {
                session: self.id.clone(),
                frame,
            },
        )
    }
    fn close_owned(&self, py: Python<'_>, host: String, epoch: u64) -> PyResult<String> {
        let pin = self
            .pin
            .ok_or_else(|| error(Fault::refuse("peer_pin_required")))?;
        let result = py
            .detach(|| ipc::close_owned(&self.socket, pin, self.id.clone(), host, epoch))
            .map_err(error)?;
        Ok(result.result.to_string())
    }
    fn close(&self, py: Python<'_>) -> PyResult<String> {
        self.control(
            py,
            Operation::Close {
                session: self.id.clone(),
            },
        )
    }
    fn detach(&self, py: Python<'_>) -> PyResult<String> {
        self.control(
            py,
            Operation::Detach {
                session: self.id.clone(),
            },
        )
    }
}
fn build_revision(revision: Option<&str>) -> Option<&str> {
    revision.filter(|value| {
        value.len() == 40
            && value
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}

#[pyfunction]
fn resolve_program(py: Python<'_>, argv: Vec<String>) -> PyResult<String> {
    let image = py
        .detach(|| environment::resolve_program(&argv))
        .map_err(error)?;
    serde_json::to_string(&image).map_err(|e| error(Fault::runtime(e)))
}

#[pyfunction]
fn installed_program_names(py: Python<'_>) -> PyResult<Vec<String>> {
    py.detach(environment::installed_program_names)
        .map_err(error)
}

#[pyfunction]
fn browser_identity(py: Python<'_>, executable: String) -> PyResult<String> {
    let identity = py
        .detach(|| standpoint_engine::profile::browser_identity(&executable))
        .map_err(error)?;
    serde_json::to_string(&identity).map_err(|e| error(Fault::runtime(e)))
}

#[pyfunction]
fn browser_seed_identity(py: Python<'_>, root: PathBuf) -> PyResult<String> {
    py.detach(|| standpoint_engine::profile::browser_seed_identity(&root))
        .map_err(error)
}

#[pyfunction]
fn browser_profile_metadata(
    py: Python<'_>,
    root: PathBuf,
    work: PathBuf,
) -> PyResult<Vec<(String, String)>> {
    py.detach(|| standpoint_engine::profile::browser_profile_metadata(&root, &work))
        .map_err(error)
}

/// Names and states of the profiles in Standpoint's own store.
#[pyfunction]
fn persistent_profiles(py: Python<'_>, store: PathBuf) -> PyResult<Vec<(String, &'static str)>> {
    py.detach(|| standpoint_engine::profile::persistent_profiles(&store))
        .map_err(error)
}

#[pyfunction]
fn delete_persistent_profile(py: Python<'_>, store: PathBuf, name: String) -> PyResult<()> {
    py.detach(|| standpoint_engine::profile::delete_persistent_profile(&store, &name))
        .map_err(error)
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("HostError", m.py().get_type::<HostError>())?;
    m.add(
        "BUILD_REVISION",
        build_revision(option_env!("STANDPOINT_BUILD_REVISION")),
    )?;
    m.add_class::<Client>()?;
    m.add_class::<RunCall>()?;
    m.add_class::<SerialSession>()?;
    m.add_class::<ProposalCall>()?;
    m.add_class::<NativeBudget>()?;
    m.add_class::<Session>()?;
    m.add_class::<Frame>()?;
    m.add_function(wrap_pyfunction!(resolve_program, m)?)?;
    m.add_function(wrap_pyfunction!(installed_program_names, m)?)?;
    m.add_function(wrap_pyfunction!(browser_identity, m)?)?;
    m.add_function(wrap_pyfunction!(browser_profile_metadata, m)?)?;
    m.add_function(wrap_pyfunction!(browser_seed_identity, m)?)?;
    m.add_function(wrap_pyfunction!(persistent_profiles, m)?)?;
    m.add_function(wrap_pyfunction!(delete_persistent_profile, m)?)?;
    grounding::register(m)?;
    Ok(())
}

#[test]
fn native_request_budget_reuses_start_and_bounds_response_wait() {
    use pyo3::types::PyBool;
    Python::initialize();
    Python::attach(|py| {
        let budget = Bound::new(py, NativeBudget::new(py)).unwrap();
        let report = budget.call_method0("report").unwrap();
        let calibration = report.get_item("calibration").unwrap();
        assert_eq!(
            report.get_item("version").unwrap().extract::<u8>().unwrap(),
            1
        );
        let status = calibration
            .get_item("status")
            .unwrap()
            .extract::<String>()
            .unwrap();
        let scale = calibration
            .get_item("scale")
            .unwrap()
            .extract::<f64>()
            .unwrap();
        assert!(matches!(status.as_str(), "calibrated" | "uncalibrated"));
        assert!((1.0..=2.0).contains(&scale));
        if status == "uncalibrated" {
            assert_eq!(scale, 2.0);
        }
        assert!(!calibration.get_item("reference").unwrap().is_none());
        assert!(!calibration.get_item("reference_id").unwrap().is_none());
        let ns = |row: &Bound<'_, PyAny>, key| row.get_item(key).unwrap().extract::<u64>().unwrap();
        let started = ns(&report, "started_ns");
        let zero = budget.call_method1("report", (0,)).unwrap();
        assert_eq!(ns(&zero, "response_deadline_ns"), started);
        assert_eq!(ns(&zero, "ipc_deadline_ns"), ns(&report, "ipc_deadline_ns"));
        assert!(ns(&zero, "elapsed_ns") >= ns(&report, "elapsed_ns"));
        assert_eq!(
            zero.get_item("exhausted_phase")
                .unwrap()
                .extract::<String>()
                .unwrap(),
            "response"
        );
        let max = budget.call_method1("report", (30_000,)).unwrap();
        assert_eq!(ns(&max, "response_deadline_ns"), started + 30_000_000_000);
        assert_eq!(
            budget
                .call_method1("wait_slice_ms", (0,))
                .unwrap()
                .extract::<u64>()
                .unwrap(),
            0
        );
        for value in [-1, 30_001] {
            assert!(
                budget
                    .call_method1("report", (value,))
                    .unwrap_err()
                    .is_instance_of::<HostError>(py)
            );
        }
        assert!(
            budget
                .call_method1("report", (PyBool::new(py, false),))
                .unwrap_err()
                .is_instance_of::<HostError>(py)
        );
    });
}

#[test]
fn native_run_call_binds_peer_and_keeps_measurements_separate() -> PyResult<()> {
    use pyo3::types::PyDict;
    use serde_json::{Value, json};
    use standpoint_engine::{
        action::{
            Ledger, mono_ns,
            run_journal::{RunAdmission, RunScope},
        },
        native::digest_form,
        run_protocol::{Capabilities, Custody, Observation, Reply, Route, StepStatus},
        token,
    };
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    // The resident chooses its incarnation at startup. Stage a completed read
    // for that identity in a separate ledger, then publish its single snapshot.
    fn saved_read(dir: &std::path::Path, scope: RunScope<'_>, id: &str) -> PathBuf {
        let stage = dir.join("seed");
        fs::DirBuilder::new().mode(0o700).create(&stage).unwrap();
        let context = token().unwrap();
        let live = Observation {
            context: &context,
            capabilities: &Capabilities {
                min_room_ms: [(Route::Atspi, 100)].into(),
                evidence_policy: "v1".into(),
            },
            width: 640,
            height: 480,
            route: Route::Atspi,
            regions: &[],
        };
        let plan = json!({
            "schema":"standpoint.run.req/v1", "mode":"execute", "context":context,
            "run_id":id, "timeout_ms":12000, "evidence_policy":"v1",
            "steps":[{"action":{"kind":"assert"}, "timeout_ms":1000,
                "wait_until":{"kind":"text","target":{"kind":"id","id":"field"},"exact":id}}]
        });
        let ledger = Ledger::new(&stage).unwrap();
        let RunAdmission::Execute(mut run) = ledger
            .admit_run(scope, plan.to_string().as_bytes(), Some(&live))
            .unwrap()
        else {
            panic!("expected a fresh run")
        };
        run.step(0, None, 1, 0, |_, receipt| {
            receipt.status = StepStatus::Passed;
            receipt.custody = Custody::Released;
            receipt.reason = "verified".into();
            receipt.evidence_digest = Some(frame::digest(id.as_bytes()));
            Ok(())
        })
        .unwrap();
        drop(run);
        drop(ledger);
        let mut files = fs::read_dir(stage).unwrap();
        let snapshot = files.next().unwrap().unwrap();
        assert!(files.next().is_none());
        let path = dir.join(snapshot.file_name());
        fs::rename(snapshot.path(), &path).unwrap();
        path
    }

    Python::initialize();
    let dir = std::env::temp_dir().join(&token().unwrap()[..16]);
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let socket = dir.join("s");
    let stop = Arc::new(AtomicBool::new(false));
    let (served, checked) = thread::scope(|scope| {
        let server = scope.spawn(|| ipc::serve(&socket, &dir, stop.clone()));
        let exercise = |py: Python<'_>| -> PyResult<()> {
            let refused = |err: PyErr, code: &str| {
                assert!(err.is_instance_of::<HostError>(py), "{err}");
                let actual = err.value(py).getattr("code").unwrap();
                assert_eq!(actual.extract::<String>().unwrap(), code);
            };
            let module = PyModule::new(py, "_native")?;
            _native(&module)?;
            let client = module.getattr("Client")?;
            let session_id = token().unwrap();
            let run_id = token().unwrap();
            let body = json!({"schema":"standpoint.run.req/v1","mode":"rejoin","run_id":run_id})
                .to_string();
            let other = token().unwrap();
            let unpinned = client.call1((&socket,))?;
            refused(
                unpinned
                    .call_method1("run_capabilities", (&other,))
                    .unwrap_err(),
                "peer_pin_required",
            );
            let session = unpinned.call_method1("session", (&session_id,))?;
            refused(
                session
                    .call_method1("negotiate_run", (&other, &body))
                    .unwrap_err(),
                "peer_pin_required",
            );

            let until = Instant::now() + Duration::from_secs(5);
            let pin = loop {
                match ipc::pin_peer(&socket) {
                    Ok(pin) => break pin,
                    Err(_) if !server.is_finished() && Instant::now() < until => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(e) => return Err(error(e)),
                }
            };
            let host = ipc::identify(&socket, Some(pin)).unwrap();
            let with_pin = |start| {
                let kw = PyDict::new(py);
                kw.set_item("peer", (pin.device, pin.inode, pin.pid, start))?;
                client.call((&socket,), Some(&kw))
            };
            let pinned = with_pin(pin.start)?;
            let wrong = with_pin(pin.start + 1)?;
            refused(
                wrong
                    .call_method1("run_capabilities", (&host,))
                    .unwrap_err(),
                "foreign_endpoint",
            );
            refused(
                pinned
                    .call_method1("run_capabilities", (&other,))
                    .unwrap_err(),
                "foreign_host",
            );
            let caps = pinned
                .call_method1("run_capabilities", (&host,))?
                .extract::<String>()?;
            let caps: Value = serde_json::from_str(&caps).unwrap();
            assert_eq!(caps["request"], "standpoint.run.req/v1");
            assert_eq!(caps["reply"], "standpoint.run.reply/v1");

            let os = py.import("os")?;
            let uid = os.call_method0("getuid")?.extract::<u32>()?;
            let gid = os.call_method0("getgid")?.extract::<u32>()?;
            let principal = format!("{uid}:{gid}:{}:{}", pin.pid, pin.start);
            let scope = RunScope {
                principal: &principal,
                incarnation: &host,
                session: &session_id,
            };
            let snapshot = saved_read(&dir, scope, &run_id);
            let bytes = fs::read(&snapshot).unwrap();
            let session = pinned.call_method1("session", (&session_id,))?;
            let negotiate = |ingress| -> PyResult<_> {
                let kw = PyDict::new(py);
                kw.set_item("ingress_ns", ingress)?;
                let call = session.call_method("negotiate_run", (&host, &body), Some(&kw))?;
                assert!(call.is_instance(&module.getattr("RunCall")?)?);
                assert!(call.getattr("measurements")?.is_none());
                Ok(call)
            };
            for (method, code) in [("cancel", "cancelled"), ("disconnect", "disconnected")] {
                let call = negotiate(mono_ns())?;
                assert!(call.call_method0(method)?.is_none());
                refused(call.call_method0("execute").unwrap_err(), code);
                assert!(call.getattr("measurements")?.is_none());
            }

            let ingress = mono_ns() - 5_500_000_000;
            let call = negotiate(ingress)?;
            let raw = call.call_method0("execute")?.extract::<String>()?;
            // Closed deserialization rejects shadow, native timing or any other extra field.
            let reply: Reply = serde_json::from_str(&raw).unwrap();
            assert_eq!(json!(reply.schema), caps["reply"]);
            assert_eq!(reply.run_id, run_id);
            assert_eq!(reply.verified_prefix, 1);
            assert_eq!(reply.receipts[0].dispatch_count, Some(0));
            assert_eq!(
                reply.receipts[0].evidence_digest,
                Some(frame::digest(run_id.as_bytes()))
            );
            let measurements = || call.getattr("measurements")?.extract::<String>();
            let saved = measurements()?;
            let m: Value = serde_json::from_str(&saved).unwrap();
            assert_eq!(m["ingress_ns"], ingress);
            assert_eq!(m["run_id"], run_id);
            assert_eq!(m["plan_digest"], reply.plan_digest);
            assert_eq!(m["request_sha256"], frame::digest(body.as_bytes()));
            assert_eq!(m["reply_sha256"], frame::digest(raw.as_bytes()));
            assert_eq!(m["shadow"], json!([]));
            assert!(m["_native_timing"]["begin_ns"].as_u64().unwrap() >= ingress);
            assert!(digest_form(m["seal"].as_str().unwrap(), 64));
            for method in ["cancel", "disconnect"] {
                assert!(call.call_method0(method)?.is_none());
                refused(
                    call.call_method0("execute").unwrap_err(),
                    "run_already_started",
                );
                assert_eq!(measurements()?, saved);
            }
            assert_eq!(fs::read(snapshot).unwrap(), bytes);
            Ok(())
        };
        let checked =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| Python::attach(exercise)));
        stop.store(true, Ordering::Release);
        (server.join().unwrap(), checked)
    });
    assert!(!socket.exists());
    fs::remove_dir_all(dir).unwrap();
    served.unwrap();
    checked.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[test]
fn native_run_call_interrupts_queued_execution_from_another_python_thread() -> PyResult<()> {
    use serde_json::{Value, json};
    use standpoint_engine::{
        run_reactor::{Owner, RunClock},
        token,
    };
    use std::{
        fs,
        io::{Read, Write},
        os::unix::{
            fs::{DirBuilderExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
        sync::mpsc,
        time::Duration,
    };

    fn read(stream: &mut UnixStream) -> std::io::Result<Value> {
        let mut size = [0; 4];
        stream.read_exact(&mut size)?;
        let mut bytes = vec![0; u32::from_be_bytes(size) as usize];
        stream.read_exact(&mut bytes)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn reply(stream: &mut UnixStream, request: &Value, result: Value) {
        let bytes = serde_json::to_vec(&json!({
            "version":1,"request_id":request["request_id"],"body_len":0,
            "result":result["result"],"error":result["error"]
        }))
        .unwrap();
        stream
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&bytes).unwrap();
    }

    Python::initialize();
    let dir = std::env::temp_dir().join(&token().unwrap()[..16]);
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let checked = std::panic::catch_unwind(|| -> PyResult<()> {
        for (command, code) in [("cancel", "cancelled"), ("disconnect", "disconnected")] {
            let socket = dir.join(command);
            let listener = UnixListener::bind(&socket).unwrap();
            fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
            let pin = ipc::pin_peer(&socket).unwrap();
            drop(listener.accept().unwrap());
            listener.set_nonblocking(true).unwrap();
            let principal = Python::attach(|py| -> PyResult<String> {
                let os = py.import("os")?;
                let uid = os.call_method0("getuid")?.extract::<u32>()?;
                let gid = os.call_method0("getgid")?.extract::<u32>()?;
                Ok(format!("{uid}:{gid}:{}:{}", pin.pid, pin.start))
            })?;
            let host = token().unwrap();
            let session = token().unwrap();
            let run_id = token().unwrap();
            let body = json!({"schema":"standpoint.run.req/v1","mode":"rejoin","run_id":run_id})
                .to_string();
            let binding =
                frame::digest(&serde_json::to_vec(&[&principal, &host, &session]).unwrap());
            let owner = Owner::default();
            let clock = || {
                RunClock::new(
                    RequestBudget::current(Kind::Ordinary),
                    4_000,
                    Instant::now() + Duration::from_secs(4),
                    Duration::ZERO,
                    Duration::ZERO,
                )
                .unwrap()
            };
            let held = owner.queue(clock()).unwrap().acquire().unwrap();
            thread::scope(|scope| -> PyResult<()> {
                let (handed_off, started) = mpsc::channel();
                let socket = &socket;
                let body = &body;
                let worker = scope.spawn(move || {
                    let end = Instant::now() + Duration::from_secs(5);
                    let mut stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < end =>
                            {
                                thread::sleep(Duration::from_millis(1));
                            }
                            Err(e) => panic!("test resident accept: {e}"),
                        }
                    };
                    stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                    let request = read(&mut stream).unwrap();
                    let mut received = vec![0; request["body_len"].as_u64().unwrap() as usize];
                    stream.read_exact(&mut received).unwrap();
                    assert_eq!(received, body.as_bytes());
                    let ticket_id = token().unwrap();
                    let digest = frame::digest(&received);
                    reply(&mut stream, &request, json!({"result":{
                        "ticket":ticket_id, "binding":binding, "ingress_ns":request["args"]["ingress_ns"],
                        "sha256":digest, "run_id":run_id,
                        "admission":{"mode":"rejoin","plan_digest":digest,"reply_sha256":digest}
                    }}));
                    assert_eq!(read(&mut stream).unwrap(), json!({"ticket":ticket_id,"command":"start"}));
                    let queued = owner.queue(clock()).unwrap();
                    let control = queued.control();
                    handed_off.send(()).unwrap();
                    let effect = socket.with_extension("effect");
                    thread::scope(|scope| {
                        let input = scope.spawn(move || {
                            let writer = queued.acquire()?;
                            fs::write(effect, b"input")?;
                            drop(writer);
                            Ok::<_, Fault>(())
                        });
                        let seen = read(&mut stream).ok();
                        match seen.as_ref().and_then(|signal| signal["command"].as_str()) {
                            Some("cancel") => control.cancel(),
                            Some("disconnect") => control.disconnect(),
                            _ => (),
                        }
                        let fault = input.join().unwrap().unwrap_err();
                        reply(&mut stream, &request, json!({"error":fault}));
                        seen.map(|signal| (signal, ticket_id))
                    })
                });
                let call =
                    ipc::RunCall::connect(socket, pin, &host, &session, body.as_bytes(), None)
                        .map_err(error)?;
                let call = Python::attach(|py| {
                    Py::new(
                        py,
                        RunCall {
                            call,
                            measurements: OnceLock::new(),
                        },
                    )
                })?;
                let running = Python::attach(|py| call.clone_ref(py));
                let execute = scope.spawn(move || {
                    Python::attach(|py| -> PyResult<_> {
                        let failure = running.call_method0(py, "execute").unwrap_err();
                        assert!(failure.is_instance_of::<HostError>(py));
                        assert!(running.bind(py).getattr("measurements")?.is_none());
                        failure.value(py).getattr("code")?.extract::<String>()
                    })
                });
                started.recv_timeout(Duration::from_secs(5)).unwrap();
                Python::attach(|py| {
                    assert!(call.call_method0(py, command)?.is_none(py));
                    Ok::<_, PyErr>(())
                })?;
                assert_eq!(execute.join().unwrap()?, code);
                let (seen, ticket_id) = worker.join().unwrap().expect("interrupt while queued");
                assert_eq!(seen, json!({"ticket":ticket_id,"command":command}));
                Ok(())
            })?;
            assert!(!socket.with_extension("effect").exists());
            drop(held);
        }
        Ok(())
    });
    fs::remove_dir_all(dir).unwrap();
    checked.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[test]
fn resident_editor_retries_only_preinput_busy() {
    use serde_json::{Value, json};
    use std::{
        fs::{self, DirBuilder, Permissions},
        io::{ErrorKind, Read, Write},
        os::unix::{
            fs::{DirBuilderExt, MetadataExt, PermissionsExt},
            net::UnixListener,
        },
        sync::mpsc::{self, TryRecvError},
        thread,
        time::{Duration, Instant},
    };

    fn exercise(
        kind: &str,
        foreign: bool,
        respond: impl Fn(usize, &Value) -> Value + Send,
    ) -> (Result<Value, String>, Vec<Value>, Duration) {
        let token = standpoint_engine::token().unwrap();
        let dir = std::env::temp_dir().join(&token[..16]);
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let socket = dir.join("s");
        let listener = UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stat = fs::metadata(&socket).unwrap();
        let pid = std::process::id();
        let pin = ipc::PeerPin {
            device: stat.dev(),
            inode: stat.ino() + u64::from(foreign),
            pid,
            start: standpoint_engine::x11::start(pid).unwrap(),
        };
        let session = Session {
            socket,
            pin: Some(pin),
            id: standpoint_engine::token().unwrap(),
            metadata: None,
        };
        let results = thread::scope(|scope| {
            let (done, stop) = mpsc::channel::<()>();
            let server = scope.spawn(move || {
                let mut requests = Vec::new();
                while stop.try_recv() == Err(TryRecvError::Empty) {
                    let mut stream = match listener.accept() {
                        Ok((stream, _)) => stream,
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(1));
                            continue;
                        }
                        Err(e) => panic!("{e}"),
                    };
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut size = [0; 4];
                    stream.read_exact(&mut size).unwrap();
                    let mut body = vec![0; u32::from_be_bytes(size) as usize];
                    stream.read_exact(&mut body).unwrap();
                    let request: Value = serde_json::from_slice(&body).unwrap();
                    let reply = respond(requests.len(), &request);
                    requests.push(request);
                    let bytes = serde_json::to_vec(&reply).unwrap();
                    stream
                        .write_all(&(bytes.len() as u32).to_be_bytes())
                        .unwrap();
                    stream.write_all(&bytes).unwrap();
                }
                requests
            });
            let started = Instant::now();
            let result = Python::attach(|py| {
                let reply = if kind == "key" {
                    session.key(py, token, "ctrl+s".into())
                } else {
                    session.type_text(py, token, "Saved\n".into())
                };
                reply
                    .map(|s| serde_json::from_str(&s).unwrap())
                    .map_err(|e| {
                        e.value(py)
                            .getattr("code")
                            .unwrap()
                            .extract::<String>()
                            .unwrap()
                    })
            });
            drop(done);
            (result, server.join().unwrap(), started.elapsed())
        });
        fs::remove_dir_all(dir).unwrap();
        results
    }

    fn fault(request: &Value, code: &str, rc: u8) -> Value {
        json!({"version":1,"request_id":request["request_id"],"body_len":0,
               "error":{"code":code,"detail":code,"rc":rc}})
    }

    Python::initialize();
    for (kind, field, value) in [("key", "chord", "ctrl+s"), ("type", "text", "Saved\n")] {
        let (ack, requests, _) = exercise(kind, false, |n, request| {
            if n == 0 {
                return fault(request, "session_busy", 2);
            }
            assert_eq!(n, 1, "checked input was replayed");
            json!({"version":1,"request_id":request["request_id"],"body_len":0,
                   "result":{"frame_id":request["args"]["frame"],"control_epoch":2,
                             "native":"checked_xtest","strokes":1}})
        });
        let ack = ack.expect("pre-input busy must lead to one checked delivery");
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0]["args"], requests[1]["args"]);
        assert_ne!(requests[0]["request_id"], requests[1]["request_id"]);
        assert_eq!(requests[0]["budget"], requests[1]["budget"]);
        assert_eq!(requests[1]["op"], kind);
        assert_eq!(requests[1]["args"][field], value);
        assert_eq!(requests[1]["args"]["frame"], ack["frame_id"]);
        assert_eq!(ack["control_epoch"], 2);
        assert_eq!(ack["native"], "checked_xtest");
    }
    let (result, calls, elapsed) = exercise("key", false, |_, r| fault(r, "session_busy", 2));
    assert_eq!(result.unwrap_err(), "session_busy");
    assert!(calls.len() > 1 && elapsed < Duration::from_secs(2));
    assert!(
        calls
            .windows(2)
            .all(|pair| pair[0]["args"] == pair[1]["args"])
    );

    for (code, rc) in [
        ("invalid_grant", 2),
        ("stale_focus", 2),
        ("custody_unavailable", 2),
        ("unsupported_chord", 2),
        ("delivery_uncertain", 2),
        ("deadline", 2),
        ("session_busy", 1),
    ] {
        let (result, calls, _) = exercise("key", false, |_, r| fault(r, code, rc));
        assert_eq!((result.unwrap_err().as_str(), calls.len()), (code, 1));
    }
    let (result, calls, _) = exercise("key", false, |_, r| {
        let mut reply = fault(r, "session_busy", 2);
        reply["body_len"] = 1.into();
        reply
    });
    assert_eq!(
        (result.unwrap_err().as_str(), calls.len()),
        ("invalid_reply", 1)
    );
    let (result, calls, _) = exercise("key", true, |_, _| unreachable!());
    assert_eq!(
        (result.unwrap_err().as_str(), calls.len()),
        ("foreign_endpoint", 0)
    );
}
