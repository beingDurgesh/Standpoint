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
        let entry = self
            .live
            .get(session)
            .ok_or_else(|| Fault::refuse("retired_session"))?;
        let handle = &entry.binding;
        let mut b = handle.try_lock().map_err(|busy| {
            // A hold in flight ends for a person. Any other input finishes first.
            entry.asked.store(true, Ordering::Release);
            try_lock_fault(busy)
        })?;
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

// A dedicated resident may receive one operator selection at startup. The
// tool request carries only its public id. Ordinary attachments have no pin.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    id: String,
    display: String,
    xauthority: PathBuf,
    pid: u32,
    start_time: u64,
    executable: PathBuf,
    xid: u32,
    expires_ns: u64,
    tab: Option<crate::cdp::TabLink>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    path: PathBuf,
    dev: u64,
    ino: u64,
    ctime_ns: i128,
    sha256: String,
}

impl Pin {
    fn check(&self) -> Result<Vec<u8>> {
        use std::{
            fs::OpenOptions,
            io::Read,
            os::unix::fs::{MetadataExt, OpenOptionsExt},
        };
        require(self.path.is_absolute(), "receiver_revoked")?;
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            )
            .open(&self.path)
            .map_err(|_| Fault::refuse("receiver_revoked"))?;
        let m = f.metadata()?;
        require(
            m.is_file()
                && m.nlink() == 1
                && m.mode() & 0o077 == 0
                && m.uid() == rustix::process::getuid().as_raw()
                && m.dev() == self.dev
                && m.ino() == self.ino
                && i128::from(m.ctime()) * 1_000_000_000 + i128::from(m.ctime_nsec())
                    == self.ctime_ns,
            "receiver_revoked",
        )?;
        let mut bytes = Vec::new();
        f.take(4097).read_to_end(&mut bytes)?;
        require(
            bytes.len() <= 4096 && frame::digest(&bytes) == self.sha256,
            "receiver_revoked",
        )?;
        Ok(bytes)
    }
}

pub(super) struct Receiver {
    pin: Pin,
    id: String,
    expires: u64,
    target: Witness,
    tab: Option<crate::cdp::LinkedTab>,
    issued: Option<(String, u32, u64)>,
    // Drop releases the seat even on resident loss. Serialize across transports.
    _seat: std::os::unix::net::UnixDatagram,
}

impl Receiver {
    pub(super) fn take(display: &str, auth: &Path, b: &Binding) -> Result<Option<Box<Self>>> {
        use std::io::Read;
        use std::os::{
            linux::net::SocketAddrExt,
            unix::net::{SocketAddr, UnixDatagram},
        };
        // Never consult a file in a borrowed application's directory. Only
        // the launching operator can pass the private resident this descriptor.
        if std::fs::read_link("/proc/self/fd/0").as_deref().ok()
            != Some(Path::new("/memfd:standpoint-receiver (deleted)"))
        {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        std::io::stdin()
            .lock()
            .take(16385)
            .read_to_end(&mut bytes)?;
        require(bytes.len() <= 16384, "invalid_receiver")?;
        let pin: Pin = serde_json::from_slice(&bytes)?;
        let s: Selection = serde_json::from_slice(&pin.check()?)?;
        let w = &b.w;
        let now = crate::action::mono_ns();
        require(
            s.display == display
                && s.xauthority == auth
                && s.xauthority.is_absolute()
                && s.executable.is_absolute()
                && s.pid == w.pid
                && s.start_time == w.start_time
                && s.xid == w.xid
                && s.executable == w.executable
                && s.id.len() == 32
                && s.id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
                && s.expires_ns > now
                && s.expires_ns - now <= 300_000_000_000,
            "invalid_receiver",
        )?;
        let addr =
            SocketAddr::from_abstract_name(format!("standpoint.receiver.{display}").as_bytes())?;
        let seat =
            UnixDatagram::bind_addr(&addr).map_err(|_| Fault::refuse("shared_input_receiver"))?;
        validate_target(&b.x, w)?;
        let tab = s.tab.map(|link| link.open(w, &s.id)).transpose()?;
        let mut receiver = Self {
            pin,
            id: s.id,
            expires: s.expires_ns,
            target: w.clone(),
            tab,
            issued: None,
            _seat: seat,
        };
        receiver.index(&b.x)?;
        Ok(Some(Box::new(receiver)))
    }

    fn live(&self) -> Result<()> {
        self.pin.check()?;
        require(crate::action::mono_ns() < self.expires, "receiver_expired")?;
        authority_live()
    }

    fn check_title(x: &X, xid: u32) -> Result<()> {
        let title = x11::title(x, xid)?.to_lowercase();
        require(
            ![
                "sign in",
                "sign-in",
                "log in",
                "login",
                "password",
                "challenge",
                "captcha",
                "verification code",
                "verify you are human",
                "human verification",
                "not a robot",
                "two-factor",
                "2fa",
                "security check",
                "passcode",
                "iniciar sesión",
                "iniciar sesion",
                "contraseña",
                "contrasena",
                "verificación humana",
                "verifica que eres humano",
            ]
            .iter()
            .any(|marker| title.contains(marker)),
            "receiver_unavailable",
        )
    }

    fn window(&self, x: &X) -> Result<u32> {
        validate_target(x, &self.target)?;
        require(
            x11::transient(x, self.target.xid)?.is_none() && neutral(x)?,
            "receiver_busy",
        )?;
        Self::check_title(x, self.target.xid)?;
        let property = x.intern_atom(true, b"_STANDPOINT_SELECTION")?.reply()?.atom;
        require(property != 0, "receiver_unavailable")?;
        let value = x
            .get_property(false, self.target.xid, property, AtomEnum::STRING, 0, 16)?
            .reply()?;
        require(
            value.format == 8 && value.bytes_after == 0,
            "receiver_unavailable",
        )?;
        std::str::from_utf8(&value.value)
            .ok()
            .and_then(|v| v.strip_prefix(&self.id)?.strip_prefix(':')?.parse().ok())
            .ok_or_else(|| Fault::refuse("receiver_unavailable"))
    }

    fn index(&mut self, x: &X) -> Result<u32> {
        self.live()?;
        if let Some(tab) = &mut self.tab {
            validate_target(x, &self.target)?;
            require(
                neutral(x)? && x11::transient(x, self.target.xid)?.is_none(),
                "receiver_busy",
            )?;
            Self::check_title(x, self.target.xid)?;
            tab.index()
        } else {
            self.window(x)
        }
    }

    pub(super) fn status(&mut self, x: &X, epoch: u64) -> Result<Value> {
        let index = self.index(x)?;
        if self
            .issued
            .as_ref()
            .is_none_or(|(_, i, e)| (*i, *e) != (index, epoch))
        {
            self.issued = Some((token()?, index, epoch));
        }
        let kind = if self.tab.is_some() {
            "browser"
        } else {
            "program"
        };
        Ok(
            json!({"id":self.id,"kind":kind,"index":index,"expires_ns":self.expires,
            "frame_id":self.issued.as_ref().unwrap().0,"xid":self.target.xid}),
        )
    }

    // Send to the exact client. XTEST could be redirected by a focus or grab change.
    fn send(&self, x: &X, before: u32, down: bool, attempted: &mut bool) -> Result<()> {
        let setup = x.setup();
        let first = setup.min_keycode;
        let map = x
            .get_keyboard_mapping(first, setup.max_keycode - first + 1)?
            .reply()?;
        let sym = if down { 0xff54 } else { 0xff52 };
        require(map.keysyms_per_keycode != 0, "unsupported_key")?;
        let code = map
            .keysyms
            .chunks(usize::from(map.keysyms_per_keycode))
            .position(|row| row[0] == sym)
            .ok_or_else(|| Fault::refuse("unsupported_key"))?;
        x11::grabbed(x, || {
            require(self.window(x)? == before, "stale_frame")?;
            let id = self.target.xid;
            require(x11::focus(x, id)? == id, "focus_mismatch")?;
            self.live()?;
            *attempted = true;
            for (ty, mask) in [
                (KEY_PRESS_EVENT, EventMask::KEY_PRESS),
                (KEY_RELEASE_EVENT, EventMask::KEY_RELEASE),
            ] {
                x.send_event(
                    false,
                    id,
                    mask,
                    KeyPressEvent {
                        response_type: ty,
                        detail: first + code as u8,
                        sequence: 0,
                        time: 0,
                        root: x11::root(x),
                        event: id,
                        child: 0,
                        root_x: 0,
                        root_y: 0,
                        event_x: 0,
                        event_y: 0,
                        state: KeyButMask::default(),
                        same_screen: true,
                    },
                )?
                .check()?;
            }
            Ok(())
        })
    }

    fn step(
        &mut self,
        x: &X,
        epoch: u64,
        frame: &str,
        down: bool,
        attempted: &mut bool,
    ) -> Result<(u32, u32)> {
        let (id, before, at) = self
            .issued
            .take()
            .ok_or_else(|| Fault::refuse("invalid_grant"))?;
        require(
            id == frame && at == epoch && self.index(x)? == before,
            "stale_frame",
        )?;
        let after = before
            .checked_add_signed(if down { 1 } else { -1 })
            .ok_or_else(|| Fault::refuse("selection_limit"))?;
        self.live()?;
        if let Some(tab) = &mut self.tab {
            tab.select(before, after, attempted)?;
        } else {
            self.send(x, before, down, attempted)?;
        }
        let end = child_deadline(0.5, Duration::from_millis(500));
        loop {
            let current = self.index(x)?;
            if current == after {
                return Ok((before, after));
            }
            require(
                current == before && Instant::now() < end,
                "receiver_unproved",
            )?;
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Binding {
    pub(super) fn receiver_status(&mut self) -> Result<Value> {
        self.holder.ai()?;
        self.refresh()?;
        require(!self.uncertain && self.geometry == 1, "receiver_revoked")?;
        self.receiver
            .as_mut()
            .ok_or_else(|| Fault::refuse("borrowed_read_only"))?
            .status(&self.x, self.control)
    }

    pub(super) fn receiver_key(&mut self, frame: &str, down: bool) -> Result<Output> {
        self.holder.ai()?;
        self.refresh()?;
        require(!self.uncertain && self.geometry == 1, "receiver_revoked")?;
        let receiver = self
            .receiver
            .as_mut()
            .ok_or_else(|| Fault::refuse("borrowed_read_only"))?;
        let mut attempted = false;
        let result = receiver.step(&self.x, self.control, frame, down, &mut attempted);
        if attempted {
            self.control += 1;
        }
        match result {
            Ok((before, after)) => Ok(json_output(
                json!({"frame_id":frame,"before":before,"after":after,
                "control_epoch":self.control,"id":receiver.id}),
            )),
            Err(_) if attempted => {
                self.uncertain = true;
                Err(Fault::runtime("delivery_uncertain"))
            }
            Err(e) => Err(e),
        }
    }
}

impl Receiver {
    pub(super) fn revoke(&mut self) {
        self.issued = None;
    }

    pub(super) fn cancel(&mut self, frame: &str) -> Result<Output> {
        require(
            self.issued.as_ref().is_some_and(|(id, _, _)| id == frame),
            "already_terminal",
        )?;
        self.issued = None;
        Ok(json_output(json!({"cancelled":frame})))
    }
}
