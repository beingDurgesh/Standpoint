mod grounding;
mod planner_runtime;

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
use std::{ffi::c_int, path::PathBuf, sync::OnceLock, thread, time::Instant};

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
    labelled_marks: OnceLock<standpoint_engine::Result<VisualMarks>>,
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
            labelled_marks: OnceLock::new(),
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
    fn program_editable(&self, py: Python<'_>) -> PyResult<String> {
        let socket = self
            .capture_socket
            .as_ref()
            .ok_or_else(|| error(Fault::refuse("invalid_frame")))?;
        let received = py
            .detach(|| {
                ipc::call_pinned(
                    socket,
                    Operation::ProgramEditable {
                        session: self.descriptor.session.clone(),
                        frame: self.descriptor.frame_id.clone(),
                    },
                    self.capture_pin,
                )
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
        if include_ocr && (languages.is_some() || budget.is_some()) {
            return self.bounded_mark_labels(py, &raster, None, languages, budget);
        }
        let inventory = py.detach(|| -> standpoint_engine::Result<&VisualMarks> {
            let marks = self.visual_marks(&raster);
            if include_ocr {
                self.labelled_marks
                    .get_or_init(|| raster.label_marks(marks))
                    .as_ref()
                    .map_err(Clone::clone)
            } else {
                Ok(marks)
            }
        });
        Ok(pythonize::pythonize(py, inventory.map_err(error)?)?)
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
    fn capture(&self, py: Python<'_>) -> PyResult<Frame> {
        let r = self.request(
            py,
            Operation::Capture {
                session: self.id.clone(),
            },
        )?;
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

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("HostError", m.py().get_type::<HostError>())?;
    m.add(
        "BUILD_REVISION",
        build_revision(option_env!("STANDPOINT_BUILD_REVISION")),
    )?;
    m.add_class::<Client>()?;
    m.add_class::<NativeBudget>()?;
    m.add_class::<Session>()?;
    m.add_class::<Frame>()?;
    m.add_function(wrap_pyfunction!(resolve_program, m)?)?;
    m.add_function(wrap_pyfunction!(installed_program_names, m)?)?;
    m.add_function(wrap_pyfunction!(browser_identity, m)?)?;
    m.add_function(wrap_pyfunction!(browser_profile_metadata, m)?)?;
    m.add_function(wrap_pyfunction!(browser_seed_identity, m)?)?;
    grounding::register(m)?;
    planner_runtime::register(m)?;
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
