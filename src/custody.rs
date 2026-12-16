//! A control stream owns exactly one private target until return or disconnect.
use super::*;
use crate::x11::{inject, position};

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Input {
    Key {
        code: u8,
        symbols: Vec<u32>,
        down: bool,
    },
    Button {
        button: u8,
        down: bool,
        x: u16,
        y: u16,
    },
    Motion {
        x: u16,
        y: u16,
    },
    Return,
}

#[derive(Default)]
pub(super) enum Holder {
    #[default]
    Ai,
    Taking(String),
    Human {
        lease: String,
        geometry: u64,
        epoch: u64,
        /// The drawable proved at take: input and releases go only to it.
        target: Witness,
        keys: HashSet<u8>,
        buttons: HashSet<u8>,
    },
    Fenced,
}
impl Holder {
    pub(super) fn name(&self) -> &'static str {
        match self {
            Self::Taking(_) => "draining",
            Self::Ai => "ai",
            Self::Human { .. } => "human",
            Self::Fenced => "fenced",
        }
    }
    pub(super) fn ai(&self) -> Result<()> {
        require(matches!(self, Self::Ai), "custody_unavailable")
    }
}

pub fn retryable_delivery(e: &Fault) -> bool {
    e.rc == 2
        && matches!(
            e.code.as_str(),
            "held_input"
                | "invalid_key_transition"
                | "invalid_button_transition"
                | "outside_viewport"
        )
}
pub fn retryable_reconciliation(e: &Fault) -> bool {
    e.rc == 2
        && matches!(
            e.code.as_str(),
            "invalid_document"
                | "human_edit_unreconciled"
                | "unstable_document"
                | "buffer_mismatch"
        )
}

fn server_keys(x: &X) -> Result<HashSet<u8>> {
    let keys = x.query_keymap()?.reply()?.keys;
    Ok((0..=u8::MAX)
        .filter(|k| keys[usize::from(*k / 8)] & (1 << (*k % 8)) != 0)
        .collect())
}
fn server_buttons(x: &X) -> Result<HashSet<u8>> {
    let mask = u16::from(x.query_pointer(x11::root(x))?.reply()?.mask);
    Ok((1..=5).filter(|b| mask & (1 << (7 + b)) != 0).collect())
}
fn neutral(x: &X) -> Result<bool> {
    Ok(server_keys(x)?.is_empty() && u16::from(x.query_pointer(x11::root(x))?.reply()?.mask) == 0)
}
pub(crate) struct Lease {
    ledger: Arc<Ledger>,
    binding: Arc<Mutex<Binding>>,
    id: String,
    session: String,
    host: String,
}
impl Service {
    pub(crate) fn reserve(&self, session: &str, host: &str) -> Result<Lease> {
        require(host == self.incarnation, "foreign_host")?;
        let handle = self
            .live
            .get(session)
            .map(|entry| &entry.binding)
            .ok_or_else(|| Fault::refuse("retired_session"))?;
        let mut b = handle.try_lock().map_err(try_lock_fault)?;
        require(
            b.owned.is_some() && b.profile.is_none(),
            "private_target_required",
        )?;
        for other in self
            .live
            .values()
            .filter(|e| e.pid == b.w.pid && !Arc::ptr_eq(&e.binding, handle))
        {
            let other = other.binding.try_lock().map_err(try_lock_fault)?;
            require(
                other.w.pid != b.w.pid || (other.browser.is_none() && other.ax.is_none()),
                "shared_input_receiver",
            )?;
        }
        b.holder.ai()?;
        require(!b.uncertain, "delivery_uncertain")?;
        let id = token()?;
        // A program's HUMAN custody holds input for its whole display, blocking siblings.
        if let Some(p) = &b.program {
            p.display.try_lock().map_err(try_lock_fault)?.take(&id)?;
        }
        b.holder = Holder::Taking(id.clone());
        Ok(Lease {
            binding: handle.clone(),
            id,
            session: session.into(),
            host: host.into(),
            ledger: self.ledger.clone(),
        })
    }
}
impl Lease {
    pub(crate) fn acquire(self, geometry: u64, epoch: u64) -> Result<(Self, u64)> {
        let mut b = self.binding.lock().map_err(Fault::runtime)?;
        require(
            matches!(&b.holder,Holder::Taking(id) if *id==self.id),
            "invalid_lease",
        )?;
        if let Some(editor) = &b.editor {
            self.ledger.read(&editor.run)?.settled()?;
        }
        b.refresh()?;
        require((b.control, b.geometry) == (epoch, geometry), "stale_view")?;
        let next = epoch
            .checked_add(1)
            .ok_or_else(|| Fault::refuse("epoch_exhausted"))?;
        x11::grabbed(&b.x, || {
            validate_target(&b.x, &b.w)?;
            require(neutral(&b.x)?, "held_input")
        })?;
        b.refresh()?;
        require((b.control, b.geometry) == (epoch, geometry), "stale_view")?;
        b.revoke();
        b.control = next;
        b.holder = Holder::Human {
            lease: self.id.clone(),
            geometry,
            epoch: next,
            target: b.w.clone(),
            keys: HashSet::new(),
            buttons: HashSet::new(),
        };
        drop(b);
        Ok((self, next))
    }
}
fn validate_target(x: &X, w: &Witness) -> Result<()> {
    let class = !w.class.is_empty();
    require(
        x11::witness_with(x, w.xid, w.pid, w.start_time, class)? == *w,
        "stale_geometry",
    )?;
    x11::unobscured(x, w)?;
    x11::focus(x, w.xid)?;
    Ok(())
}

impl Lease {
    pub(crate) fn reply(
        &self,
        epoch: u64,
        input: Input,
        send: impl FnOnce(Result<Output>) -> Result<()>,
    ) -> Result<bool> {
        let mut b = self.binding.lock().map_err(Fault::runtime)?;
        let returning = matches!(input, Input::Return);
        let result = self.apply(&mut b, epoch, input);
        let done = returning && result.is_ok();
        if let Err(e) = send(result) {
            if done {
                b.holder = Holder::Fenced;
                b.revoke();
            }
            return Err(e);
        }
        if done {
            b.human_return = Some((epoch, b.control));
        }
        Ok(done)
    }
    fn apply(&self, b: &mut Binding, epoch: u64, input: Input) -> Result<Output> {
        if let Err(e) = b.refresh() {
            self.fence(b);
            return Err(e);
        }
        let (geometry, expected, target) = match &b.holder {
            Holder::Human {
                lease,
                geometry,
                epoch,
                target,
                ..
            } if lease == &self.id => (*geometry, *epoch, target.clone()),
            _ => return Err(Fault::refuse("invalid_lease")),
        };
        // A dialog opening or closing moves the active drawable off the pinned target.
        if b.control != expected || geometry != b.geometry || b.w != target {
            self.fence(b);
            return Err(Fault::refuse("stale_lease"));
        }
        require(epoch == expected, "stale_lease")?;
        let returning = matches!(input, Input::Return);
        // Keep the receiver fenced through every checked request, including partial delivery.
        let mut holder = std::mem::replace(&mut b.holder, Holder::Fenced);
        let Holder::Human { keys, buttons, .. } = &mut holder else {
            unreachable!()
        };
        let main = b.main();
        let x = &b.x;
        let w = &target;
        let delivery = x11::grabbed(x, || {
            validate_target(x, w)?;
            drain(x, main, &mut b.geometry, &mut b.control, &mut b.dead)?;
            require(epoch == b.control && geometry == b.geometry, "stale_lease")?;
            require(
                server_keys(x)? == *keys && server_buttons(x)? == *buttons,
                "input_state_changed",
            )?;
            match input {
                Input::Return => require(
                    keys.is_empty() && buttons.is_empty() && neutral(x)?,
                    "held_input",
                ),
                Input::Motion { x, y } => position(&b.x, w, x, y),
                Input::Key {
                    code,
                    down,
                    symbols,
                } => {
                    let setup = b.x.setup();
                    require(
                        b.x.get_keyboard_mapping(code, 1)?.reply()?.keysyms == symbols,
                        "keyboard_layout_mismatch",
                    )?;
                    require(
                        (setup.min_keycode..=setup.max_keycode).contains(&code)
                            && keys.contains(&code) != down,
                        "invalid_key_transition",
                    )?;
                    if down {
                        keys.insert(code);
                    }
                    inject(
                        &b.x,
                        if down {
                            KEY_PRESS_EVENT
                        } else {
                            KEY_RELEASE_EVENT
                        },
                        code,
                        (0, 0),
                    )?;
                    if !down {
                        keys.remove(&code);
                    }
                    Ok(())
                }
                Input::Button { button, down, x, y } => {
                    require(
                        (1..=5).contains(&button) && buttons.contains(&button) != down,
                        "invalid_button_transition",
                    )?;
                    position(&b.x, w, x, y)?;
                    if down {
                        buttons.insert(button);
                    }
                    inject(
                        &b.x,
                        if down {
                            BUTTON_PRESS_EVENT
                        } else {
                            BUTTON_RELEASE_EVENT
                        },
                        button,
                        (0, 0),
                    )?;
                    if !down {
                        buttons.remove(&button);
                    }
                    Ok(())
                }
            }
        });
        b.holder = holder;
        if let Err(e) = delivery {
            if !retryable_delivery(&e) {
                self.fence(b);
            }
            return Err(e);
        }
        if returning {
            let document = if b.editor.is_some() {
                let sample = match b.sample(&self.session, &self.host, true) {
                    Ok(sample) => sample,
                    Err(e) => {
                        self.fence(b);
                        return Err(e);
                    }
                };
                b.editor.as_ref().unwrap().reconcile(sample).map(Some)
            } else {
                Ok(None)
            };
            // OCR and document I/O ran without the server grab. Recheck even on
            // a repairable document refusal before allowing another human input.
            let main = b.main();
            let current = b.refresh().and_then(|()| {
                x11::grabbed(&b.x, || {
                    drain(&b.x, main, &mut b.geometry, &mut b.control, &mut b.dead)?;
                    require(
                        (epoch, geometry, &target) == (b.control, b.geometry, &b.w),
                        "stale_lease",
                    )?;
                    validate_target(&b.x, &target)?;
                    require(neutral(&b.x)?, "input_state_changed")
                })
            });
            if let Err(e) = current {
                self.fence(b);
                return Err(e);
            }
            let edit = document.inspect_err(|e| {
                if !retryable_reconciliation(e) {
                    self.fence(b);
                }
            })?;
            let Some(next) = epoch.checked_add(1) else {
                self.fence(b);
                return Err(Fault::refuse("epoch_exhausted"));
            };
            if let Some((saved, expected, proof)) = edit {
                let e = b.editor.as_mut().unwrap();
                e.doc.saved = (expected == saved).then_some(proof);
                e.doc.expected = expected;
                e.disk = saved;
                e.projection = None;
                e.publication = None;
            }
            b.control = next;
            b.revoke();
            b.holder = Holder::Ai;
            b.release_input(&self.id);
        }
        Ok((
            json!({"holder":if returning {"ai"} else {"human"},"control_epoch":b.control}),
            vec![],
        ))
    }
    fn fence(&self, b: &mut Binding) {
        if !matches!(&b.holder,Holder::Human{lease,..} if lease==&self.id) {
            return;
        }
        let Holder::Human {
            keys,
            buttons,
            target,
            ..
        } = std::mem::replace(&mut b.holder, Holder::Fenced)
        else {
            unreachable!()
        };
        b.release_input(&self.id);
        b.revoke();
        b.control = b.control.saturating_add(1);
        // Never send releases to a different or already retired target.
        if !b.retired {
            let _ = x11::grabbed(&b.x, || {
                validate_target(&b.x, &target)?;
                for key in keys {
                    inject(&b.x, KEY_RELEASE_EVENT, key, (0, 0))?;
                }
                for button in buttons {
                    inject(&b.x, BUTTON_RELEASE_EVENT, button, (0, 0))?;
                }
                require(neutral(&b.x)?, "drain_unproved")
            });
        }
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        x11::deadline(Instant::now() + Duration::from_secs(2));
        let mut b = match self.binding.lock() {
            Ok(b) => b,
            Err(error) => {
                // Release only this lease's reservation. The poisoned binding
                // cannot prove a receiver for X11 input releases.
                error.into_inner().release_input(&self.id);
                return;
            }
        };
        if matches!(&b.holder,Holder::Taking(id) if id==&self.id) {
            b.holder = Holder::Ai;
            b.release_input(&self.id);
        } else {
            self.fence(&mut b);
        }
    }
}
impl Editor {
    fn reconcile(&self, (meta, rgb): Output) -> Result<(String, String, Value)> {
        let frame = serde_json::from_value(meta)?;
        let (bytes, proof) = self.doc.read()?;
        let saved = String::from_utf8(bytes).map_err(|_| Fault::refuse("invalid_document"))?;
        let expected = match Document::buffer(&frame, &rgb, &saved) {
            Ok(_) => saved.clone(),
            Err(e) if e.code == "buffer_mismatch" => {
                require(saved == self.disk, "human_edit_unreconciled")?;
                if saved == self.doc.expected {
                    return Err(e);
                }
                Document::buffer(&frame, &rgb, &self.doc.expected)?;
                self.doc.expected.clone()
            }
            Err(e) => return Err(e),
        };
        require(self.doc.read()?.1 == proof, "unstable_document")?;
        Ok((saved, expected, proof))
    }
}
