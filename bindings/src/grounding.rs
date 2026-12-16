//! Retain a grounding only after joining a captured frame to the live resident publication.
use crate::{Frame, Session, error};
use pyo3::{
    prelude::*,
    types::{PyBytes, PyString},
};
use serde::Deserialize;
use serde_json::Value;
use standpoint_engine::{
    Fault, Result,
    action::Proposal,
    authority::{
        Operation,
        grounding::{self, Binding, Choice, FrameIdentity, Identity, Json, Retained},
    },
    frame,
    ipc::{self, PeerPin},
    require, token,
    vision::Raster,
};
use std::path::PathBuf;

struct Publication {
    socket: PathBuf,
    pin: PeerPin,
    session: String,
    frame: String,
}

impl Publication {
    fn for_capture(session: &Session, frame: &Frame) -> Result<Self> {
        require(
            frame.capture_socket.as_ref() == Some(&session.socket)
                && frame.descriptor.session == session.id
                && frame.descriptor.guest.is_none(),
            "foreign_ground_frame",
        )?;
        let credit = frame
            .credit
            .as_ref()
            .ok_or_else(|| Fault::refuse("missing_credit"))?;
        let pin = credit.peer_pin(&session.socket)?;
        require(
            session.pin.is_none_or(|expected| expected == pin),
            "foreign_endpoint",
        )?;
        Ok(Self {
            socket: session.socket.clone(),
            pin,
            session: session.id.clone(),
            frame: frame.descriptor.frame_id.clone(),
        })
    }

    fn read(&self) -> Result<Value> {
        Ok(ipc::call_pinned(
            &self.socket,
            Operation::GroundPublication {
                session: self.session.clone(),
                frame: self.frame.clone(),
            },
            Some(self.pin),
        )?
        .result)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroundEvidence {
    run: String,
    frame: Value,
    targets: Vec<Json>,
    choices: Vec<Choice>,
}

struct Preparation {
    publication: Publication,
    evidence_sha256: String,
    retained: Retained,
}

impl Preparation {
    fn new(session: &Session, capture: &Frame, task: &str) -> Result<Self> {
        require(task.len() <= grounding::MAX_METADATA, "metadata_limit")?;
        let publication = Publication::for_capture(session, capture)?;
        let evidence = publication.read()?;
        let evidence_sha256 = frame::digest(&serde_json::to_vec(&evidence)?);
        let evidence: GroundEvidence = serde_json::from_value(evidence)?;
        let native = &capture.descriptor;
        require(
            evidence.frame == serde_json::to_value(native)?,
            "unbound_observation",
        )?;
        let binding = Binding {
            run_id: evidence.run,
            surface_id: native.session.clone(),
            window_id: format!("{:#x}", native.xid),
            generation: native.sequence,
            control_epoch: native.control_epoch,
            capsule_generation: native.host.clone(),
        };
        let identity = Identity {
            observation_id: token()?,
            attempt_id: token()?,
            lease_id: native.session.clone(),
            frame: FrameIdentity {
                binding: binding.clone(),
                frame_id: native.frame_id.clone(),
                seq: native.sequence,
                sha256_rgb24: native.sha256.clone(),
                width: native.width,
                height: native.height,
                stride: native.stride,
            },
            publication: binding,
        };
        let describe = Raster::new(native, &capture.bytes)?.describe(None)?;
        let describe = grounding::parse_json(&serde_json::to_vec(&describe)?)?;
        let retained = grounding::prepare_retained(
            task.into(),
            identity,
            describe,
            &capture.bytes,
            evidence.targets,
            evidence.choices,
        )?;
        Ok(Self {
            publication,
            evidence_sha256,
            retained,
        })
    }

    fn decode_live(&self, bytes: &[u8]) -> Result<Json> {
        let decision = self.retained.decode_live(bytes)?;
        let current = self.publication.read()?;
        require(
            frame::digest(&serde_json::to_vec(&current)?) == self.evidence_sha256,
            "changed_ground_publication",
        )?;
        Ok(decision)
    }
}

#[pyclass(module = "standpoint._native")]
struct PreparedObservation(Option<Preparation>);

impl PreparedObservation {
    fn open(&self) -> PyResult<&Preparation> {
        self.0
            .as_ref()
            .ok_or_else(|| error(Fault::refuse("closed_preparation")))
    }
}

#[pymethods]
impl PreparedObservation {
    #[getter]
    fn observation_id(&self) -> PyResult<&str> {
        Ok(&self.open()?.retained.identity().observation_id)
    }

    /// Ordered public records. The digest covers this JSON array with sorted object keys.
    fn inventory<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        Ok(pythonize::pythonize(py, self.open()?.retained.inventory())?)
    }

    fn inventory_sha256(&self) -> PyResult<&str> {
        Ok(self.open()?.retained.inventory_sha256())
    }

    fn decode_live<'py>(
        &self,
        py: Python<'py>,
        decision_json: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let preparation = self.open()?;
        let bytes = if let Ok(bytes) = decision_json.cast::<PyBytes>() {
            bytes.as_bytes()
        } else {
            decision_json.cast::<PyString>()?.to_str()?.as_bytes()
        };
        let decision = py
            .detach(|| preparation.decode_live(bytes))
            .map_err(error)?;
        Ok(pythonize::pythonize(py, &decision)?)
    }

    fn close(&mut self) {
        self.0 = None;
    }
}

#[pyfunction]
fn _ground_prepare(
    py: Python<'_>,
    session: &Session,
    frame: &Frame,
    task: &str,
) -> PyResult<PreparedObservation> {
    py.detach(|| Preparation::new(session, frame, task))
        .map(|prepared| PreparedObservation(Some(prepared)))
        .map_err(error)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PreparedObservation>()?;
    m.add_function(wrap_pyfunction!(_ground_prepare, m)?)?;
    m.add_function(wrap_pyfunction!(_proposal_digest, m)?)
}

/// Use the host's normalization for the caller's known binding mode.
#[pyfunction]
fn _proposal_digest(body: &str, mode: &str) -> PyResult<String> {
    let mut proposal = Proposal::decode(body).map_err(error)?;
    match mode {
        "visual" => proposal.normalize_visual(),
        "editor" => proposal.normalize(),
        _ => Err(Fault::refuse("invalid_proposal_mode")),
    }
    .map_err(error)
}

#[cfg(test)]
mod tests {
    use super::_proposal_digest;
    use pyo3::{prelude::*, types::PyModule};
    use serde_json::json;

    #[test]
    fn proposal_digest_uses_mode_and_normalized_chord() {
        Python::initialize();
        let body = |key| {
            json!({
                "run": "run", "proposal_id": "proposal", "host": "host", "session": "session",
                "frame": "frame", "target": "frame",
                "decision": {"schema": "cu.action/v1", "observation": "observation", "confidence": 1,
                    "need_reasoning": null, "expectation": {"kind": "state_change", "region": null},
                    "action": {"kind": "key", "x": null, "y": null, "keysym": key, "text": null,
                        "ms": null, "element_id": null, "mark_id": null}}
            })
            .to_string()
        };
        let expected = _proposal_digest(&body("Return"), "visual").unwrap();
        assert_eq!(
            expected,
            _proposal_digest(&body("return"), "visual").unwrap()
        );
        assert_ne!(expected, _proposal_digest(&body("Tab"), "visual").unwrap());
        assert!(_proposal_digest(&body("Return"), "editor").is_err());
        assert!(_proposal_digest(&body("Return"), "other").is_err());
    }

    #[test]
    fn python_cannot_construct_retained_grounding() {
        Python::initialize();
        Python::attach(|py| {
            let module = PyModule::new(py, "_native").unwrap();
            super::register(&module).unwrap();
            let class = module.getattr("PreparedObservation").unwrap();
            assert!(class.call0().is_err());
            assert!(class.call1((py.None(),)).is_err());
            let prepare = module.getattr("_ground_prepare").unwrap();
            let invented = pyo3::types::PyDict::new(py);
            assert!(prepare.call1((&invented, &invented, "task")).is_err());
        });
    }
}
