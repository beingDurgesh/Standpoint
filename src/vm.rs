//! Borrowed viewer identity, native guest raster, one-use input grants and effect checks.
use crate::{
    Fault, Result,
    atspi::{bounded, bounded_for, call, children, connect, identity},
    hex, require,
    x11::{self, Witness, X},
};
use atspi_common::{Role, State, StateSet};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs,
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio::runtime::{Builder, Runtime};
use zbus::{
    Connection,
    zvariant::{DynamicDeserialize, DynamicType},
};

// Private resident integration surface. No new endpoint or advertised route.
#[path = "run_serial.rs"]
pub mod run_serial;

const ACCESSIBLE: &str = "org.a11y.atspi.Accessible";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub run: String,
    socket: PathBuf,
    bus_id: String,
    app: String,
    executable_sha256: String,
    protocol: Protocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) bridge: Option<PathBuf>,
    #[serde(skip)]
    selected_target: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Protocol {
    Vnc,
    Spice,
}

impl Protocol {
    fn scheme(self) -> &'static str {
        ["vnc", "spice"][self as usize]
    }
    fn parse(scheme: &str) -> Option<Self> {
        [Self::Vnc, Self::Spice]
            .into_iter()
            .find(|p| p.scheme() == scheme)
    }
}

type Rect = (i32, i32, i32, i32);
struct Widget {
    path: String,
    rect: Rect,
}

pub(crate) struct Viewer {
    pub(crate) registration: Registration,
    runtime: Runtime,
    bus: Connection,
    widget: Widget,
    bridge: Option<(Connection, Layout)>,
    grant: Option<Grant>,
    pub(crate) epoch: (u64, u64),
}

fn arguments(raw: &[u8], protocol: Protocol, target: Option<&str>) -> Result<()> {
    let code = "viewer_arguments";
    let bad = || Fault::refuse(code);
    let mut args = raw.strip_suffix(&[0]).ok_or_else(bad)?.split(|&c| c == 0);
    require(!args.next().unwrap_or_default().is_empty(), code)?;
    let first = args.next().ok_or_else(bad)?;
    let uri = if let Some(value) = first.strip_prefix(b"--zoom=") {
        let zoom = std::str::from_utf8(value)
            .ok()
            .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|s| s.parse::<u16>().ok());
        require(zoom.is_some_and(|n| (10..=400).contains(&n)), code)?;
        args.next().ok_or_else(bad)?
    } else {
        first
    };
    let uri = std::str::from_utf8(uri).map_err(|_| bad())?;
    require(
        target.is_none_or(|selected| selected == uri),
        "viewer_target_mismatch",
    )?;
    let (scheme, address) = uri.split_once("://").ok_or_else(bad)?;
    require(
        args.next().is_none()
            && !address.is_empty()
            && !uri.chars().any(|c| c.is_whitespace() || c.is_control())
            && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+.-".contains(&c)),
        code,
    )?;
    require(
        Protocol::parse(scheme) == Some(protocol),
        "viewer_protocol_mismatch",
    )
}

fn widget_bounds((x, y, w, h): Rect, (wx, wy, ww, wh): Rect) -> Result<()> {
    require(
        w > 0
            && h > 0
            && x >= wx
            && y >= wy
            && x.checked_add(w)
                .is_some_and(|r| i64::from(r) <= i64::from(wx) + i64::from(ww))
            && y.checked_add(h)
                .is_some_and(|b| i64::from(b) <= i64::from(wy) + i64::from(wh)),
        "viewer_widget_bounds",
    )
}

fn accept_widget(found: &mut Option<Widget>, path: &str, rect: Rect, window: Rect) -> Result<()> {
    require(found.is_none(), "viewer_widget_ambiguous")?;
    widget_bounds(rect, window)?;
    *found = Some(Widget {
        path: path.into(),
        rect,
    });
    Ok(())
}

impl Registration {
    pub fn validate_launch(&self, raw: &[u8]) -> Result<()> {
        arguments(raw, self.protocol, self.selected_target.as_deref())
    }
    pub fn validate_pin(&self) -> Result<()> {
        require(
            crate::native::digest_form(&self.executable_sha256, 64),
            "viewer_binary_digest",
        )
    }

    async fn widget(&self, bus: &Connection, w: &Witness) -> Result<Widget> {
        identity(bus, &self.bus_id, &self.app, w.pid).await?;
        let windows = children(bus, &self.app, "/org/a11y/atspi/accessible/root").await?;
        let [window] = windows.as_slice() else {
            return Err(Fault::refuse("viewer_window_ambiguous"));
        };
        let frame = (w.x.into(), w.y.into(), w.width.into(), w.height.into());
        let (mut stack, mut seen, mut found) = (vec![window.clone()], HashSet::new(), None);
        while let Some(node) = stack.pop() {
            require(seen.insert(node.clone()), "ax_tree_incomplete")?;
            let path = node.path_as_str();
            let states: StateSet = call(bus, &self.app, path, ACCESSIBLE, "GetState", &()).await?;
            require(!states.contains(State::Defunct), "ax_defunct")?;
            let role: u32 = call(bus, &self.app, path, ACCESSIBLE, "GetRole", &()).await?;
            let showing = states.contains(State::Showing);
            if node == *window || role == Role::DrawingArea as u32 && showing {
                let iface = "org.a11y.atspi.Component";
                let rect: Rect = call(bus, &self.app, path, iface, "GetExtents", &0u32).await?;
                if node == *window {
                    require(
                        role == Role::Frame as u32 && showing && rect == frame,
                        "viewer_window_mismatch",
                    )?;
                } else {
                    accept_widget(&mut found, path, rect, frame)?;
                }
            }
            let descendants = children(bus, &self.app, path).await?;
            require(
                seen.len() + stack.len() + descendants.len() <= 256,
                "ax_tree_incomplete",
            )?;
            stack.extend(descendants);
        }
        found.ok_or_else(|| Fault::refuse("viewer_widget_missing"))
    }
}

async fn port<T: for<'d> DynamicDeserialize<'d>, B: Serialize + DynamicType>(
    bus: &Connection,
    method: &str,
    body: &B,
) -> Result<T> {
    let iface = Some("org.standpoint.Viewport1");
    bus.call_method(None::<&str>, "/Viewport", iface, method, body)
        .await
        .and_then(|m| m.body().deserialize())
        .map_err(Fault::runtime)
}

impl Viewer {
    pub(crate) fn new(r: Registration, x: &X, w: &Witness, epoch: (u64, u64)) -> Result<Self> {
        require(
            crate::action::valid_id(&r.run)
                && w.executable
                    .file_name()
                    .is_some_and(|s| s == "remote-viewer")
                && w.class == "remote-viewer\0Remote-viewer\0"
                && r.bus_id.len() == 32
                && r.bus_id.bytes().all(|c| c.is_ascii_hexdigit())
                && zbus::names::UniqueName::try_from(r.app.as_str()).is_ok(),
            "viewer_identity_mismatch",
        )?;
        x11::unobscured(x, w)?;
        let mut hash = Sha256::new();
        let mut exe = fs::File::open(format!("/proc/{}/exe", w.pid))?;
        let mut buf = [0; 16384];
        while let n @ 1.. = std::io::Read::read(&mut exe, &mut buf)? {
            hash.update(&buf[..n]);
        }
        require(
            hex(&hash.finalize()) == r.executable_sha256,
            "viewer_binary_mismatch",
        )?;
        // Bind to the explicitly selected direct URI. Never expose the URI or
        // infer its backend from the remote window title.
        r.validate_launch(&fs::read(format!("/proc/{}/cmdline", w.pid))?)?;
        let runtime = Builder::new_current_thread().enable_all().build()?;
        let (bus, widget) = bounded(&runtime, async {
            let bus = connect(&r.socket).await?;
            let widget = r.widget(&bus, w).await?;
            Ok((bus, widget))
        })?;
        let bridge = r
            .bridge
            .as_ref()
            .map(|path| {
                bounded(&runtime, async {
                    crate::ipc::endpoint(path)?;
                    let stream = tokio::net::UnixStream::connect(path).await?;
                    let peer = stream.peer_cred()?;
                    require(
                        peer.pid().and_then(|p| u32::try_from(p).ok()) == Some(w.pid)
                            && peer.uid() == rustix::process::getuid().as_raw()
                            && x11::start(w.pid)? == w.start_time,
                        "viewer_peer_mismatch",
                    )?;
                    let bus = zbus::connection::Builder::unix_stream(stream)
                        .p2p()
                        .auth_mechanism(zbus::AuthMechanism::External)
                        .build()
                        .await
                        .map_err(Fault::runtime)?;
                    let (layout, _) = sample(&bus, w.xid).await?;
                    require(layout.protocol == r.protocol, "viewer_protocol_mismatch")?;
                    widget_bounds(layout.rect, widget.rect)?;
                    Ok((bus, layout))
                })
            })
            .transpose()?;
        x11::unobscured(x, w)?;
        Ok(Self {
            registration: r,
            runtime,
            bus,
            widget,
            epoch,
            bridge,
            grant: None,
        })
    }

    pub(crate) fn observe(&self, x: &X, w: &Witness) -> Result<Value> {
        x11::unobscured(x, w)?;
        let widget = bounded(&self.runtime, self.registration.widget(&self.bus, w))?;
        require(widget.path == self.widget.path, "viewer_widget_replaced")?;
        x11::unobscured(x, w)?;
        require(widget.rect == self.widget.rect, "viewer_geometry_changed")?;
        if let Some((bus, l)) = &self.bridge {
            let pin = (w.xid, l.generation, l.rect);
            let current: bool = bounded(&self.runtime, port(bus, "Current", &pin))?;
            require(current, "viewer_generation_changed")?;
        }
        Ok(json!({"protocol":self.registration.protocol,"widget_root_xywh":widget.rect}))
    }
}

#[derive(Debug, PartialEq, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Layout {
    generation: u64,
    protocol: Protocol,
    rect: Rect,
    width: u16,
    height: u16,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Viewport {
    layout: Layout,
    target: Option<String>,
}
impl Viewport {
    /// Map an image pixel to the containing guest pixel. The image excludes window chrome.
    pub fn guest_at_root(&self, x: i32, y: i32) -> Result<(i32, i32)> {
        let l = &self.layout;
        let (rx, ry, rw, rh) = l.rect;
        let dx = i64::from(x) - i64::from(rx);
        let dy = i64::from(y) - i64::from(ry);
        require(
            (0..i64::from(rw)).contains(&dx) && (0..i64::from(rh)).contains(&dy),
            "guest_point_outside",
        )?;
        let (gw, gh) = (i64::from(l.width), i64::from(l.height));
        let (rw, rh) = (i64::from(rw), i64::from(rh));
        // gtk-vnc truncates the non-limiting extent. spice-gtk maps both axes
        // using the horizontal endpoint ratio in transform_input.
        let (num, den) = match l.protocol {
            Protocol::Vnc if rw * gh >= rh * gw => (gw, rw),
            Protocol::Vnc => (gh, rh),
            Protocol::Spice => (gw - 1, rw - 1),
        };
        require(den > 0 && gw > 0 && gh > 0, "invalid_extent")?;
        let (gx, gy) = (dx * num / den, dy * num / den);
        require(gx < gw && gy < gh, "guest_point_outside")?;
        Ok((gx as i32, gy as i32))
    }
    pub(crate) fn valid(&self, w: u16, h: u16) -> bool {
        let l = &self.layout;
        let (x, y, rw, rh) = l.rect;
        (l.width, l.height) == (w, h)
            && l.generation != 0
            && rw > 0
            && rh > 0
            && x.checked_add(rw).is_some()
            && y.checked_add(rh).is_some()
            && self
                .target
                .as_ref()
                .is_none_or(|t| t.len() == 48 && t.bytes().all(|b| b.is_ascii_hexdigit()))
    }
}

async fn sample(bus: &Connection, xid: u32) -> Result<(Layout, Vec<u8>)> {
    let (generation, protocol, rect, width, height, rgb): (u64, String, Rect, u16, u16, Vec<u8>) =
        port(bus, "Sample", &xid).await?;
    let protocol =
        Protocol::parse(&protocol).ok_or_else(|| Fault::refuse("viewer_protocol_mismatch"))?;
    require(
        generation > 0 && rgb.len() == crate::frame::extent(width, height)?,
        "invalid_guest_raster",
    )?;
    let layout = Layout {
        generation,
        protocol,
        rect,
        width,
        height,
    };
    Ok((layout, rgb))
}

struct Grant {
    frame: String,
    target: String,
    rgb: Vec<u8>,
}
pub(crate) struct Intent {
    region: (u16, u16, u16, u16),
    prior: String,
    landing: Option<(i32, i32)>,
}

fn region_digest(rgb: &[u8], width: u16, (x, y, w, h): (u16, u16, u16, u16)) -> String {
    let mut sha = Sha256::new();
    for row in y..y + h {
        let start = (usize::from(row) * usize::from(width) + usize::from(x)) * 3;
        sha.update(&rgb[start..start + usize::from(w) * 3]);
    }
    hex(&sha.finalize())
}

impl Viewer {
    fn bridge(&self) -> Result<&(Connection, Layout)> {
        self.bridge
            .as_ref()
            .ok_or_else(|| Fault::refuse("viewer_bridge_required"))
    }
    fn raster(&self, w: &Witness) -> Result<Vec<u8>> {
        let (bus, pinned) = self.bridge()?;
        let (layout, rgb) = bounded(&self.runtime, sample(bus, w.xid))?;
        require(&layout == pinned, "viewer_generation_changed")?;
        Ok(rgb)
    }
    pub(crate) fn revoke(&mut self) {
        self.grant = None;
    }
    pub(crate) fn publish(
        &mut self,
        session: &str,
        host: &str,
        w: &Witness,
        sequence: u64,
        gesture: bool,
    ) -> Result<(Value, Vec<u8>)> {
        use crate::frame::{Frame, digest, ns};
        let start = Instant::now();
        let rgb = self.raster(w)?;
        let capture_ns = ns(start);
        let layout = self.bridge()?.1.clone();
        let id = crate::token()?;
        let target = gesture.then(crate::token).transpose()?;
        if let Some(target) = &target {
            self.grant = Some(Grant {
                frame: id.clone(),
                target: target.clone(),
                rgb: rgb.clone(),
            });
        }
        let hash_start = Instant::now();
        let sha256 = digest(&rgb);
        let f = Frame {
            session: session.into(),
            host: host.into(),
            pid: w.pid,
            start_time: w.start_time,
            frame_id: id,
            sequence,
            geometry_epoch: self.epoch.0,
            control_epoch: self.epoch.1,
            xid: w.xid,
            width: layout.width,
            height: layout.height,
            stride: usize::from(layout.width) * 3,
            depth: 24,
            bpp: 24,
            source: "remote_viewer".into(),
            guest: Some(Viewport { layout, target }),
            sha256,
            capture_ns,
            normalize_ns: 0,
            hash_ns: ns(hash_start),
            publish_ns: ns(start),
        };
        Ok((serde_json::to_value(f)?, rgb))
    }
    pub(crate) fn prepare(&mut self, p: &crate::action::Proposal, w: &Witness) -> Result<Intent> {
        let g = self
            .grant
            .take()
            .ok_or_else(|| Fault::refuse("target_not_issued"))?;
        require(p.frame == g.frame && p.target == g.target, "invalid_target")?;
        let (_, layout) = self.bridge()?;
        let (a, (rx, ry, rw, rh)) = (&p.decision.action, layout.rect);
        let landing = if let (Some(x), Some(y)) = (a.x, a.y) {
            require(
                (0..i32::from(layout.width)).contains(&x)
                    && (0..i32::from(layout.height)).contains(&y),
                "guest_point_outside",
            )?;
            let project = |p: i32, extent: u16, root: i32, size: i32| {
                i32::try_from(i64::from(root) + i64::from(p) * i64::from(size) / i64::from(extent))
                    .map_err(Fault::runtime)
            };
            Some((
                project(x, layout.width, rx, rw)?,
                project(y, layout.height, ry, rh)?,
            ))
        } else {
            None
        };
        p.check_extent(layout.width, layout.height)?;
        let region = p.guest_region()?;
        let prior = region_digest(&g.rgb, layout.width, region);
        require(
            region_digest(&self.raster(w)?, layout.width, region) == prior,
            "guest_region_changed",
        )?;
        Ok(Intent {
            region,
            prior,
            landing,
        })
    }
    pub(crate) fn deliver(
        &self,
        p: &crate::action::Proposal,
        w: &Witness,
        intent: Intent,
        record: &mut Value,
    ) -> Result<()> {
        use crate::action::mono_ns;
        let (bus, layout) = self.bridge()?;
        let (a, generation) = (&p.decision.action, layout.generation);
        let keysym = a
            .keysym
            .as_deref()
            .map_or(0, |s| u32::from(s.as_bytes()[0]));
        let args = (
            w.xid,
            generation,
            a.kind.as_str(),
            a.x.unwrap_or(0),
            a.y.unwrap_or(0),
            keysym,
            layout.rect,
            intent.region,
            intent.prior.as_str(),
        );
        record["before"] = json!({"region":intent.region,"sha256":intent.prior,"generation":generation,"projected_root":intent.landing});
        record["dispatch_begin_mono_ns"] = json!(mono_ns());
        record["dispatch_count"] = Value::Null;
        let ack: bool = bounded(&self.runtime, port(bus, "Gesture", &args))?;
        record["dispatch_end_mono_ns"] = json!(mono_ns());
        record["dispatch_count"] = json!(u8::from(ack));
        require(ack, "viewer_gesture_refused")?;
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            let after = region_digest(&self.raster(w)?, layout.width, intent.region);
            if after != intent.prior {
                record["effect"] = json!({"region":intent.region,"sha256":after,"generation":generation,"verified_mono_ns":mono_ns()});
                return Ok(());
            }
            require(crate::authority::retry_poll(until), "guest_effect_missing")?;
        }
    }
}

pub mod endpoint {
    use super::{Protocol, Registration, bounded, bounded_for, call, connect, x11};
    use crate::{Fault, Result, action::Proposal, hex, ipc, native, provider, require, token};
    use rustix::{
        fs::{self as fd, AtFlags, Mode, OFlags},
        process::getuid,
    };
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};
    use std::{
        cell::Cell,
        collections::HashSet,
        fs::{self, File, Metadata},
        io::{Read, Write},
        net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, TcpListener, TcpStream},
        os::{
            fd::AsRawFd,
            unix::{
                fs::{DirBuilderExt, FileTypeExt, MetadataExt},
                net::UnixStream,
                process::CommandExt,
            },
        },
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };
    use tokio::runtime::Builder;
    use x11rb::protocol::xproto::ConnectionExt;

    pub const TARGET_LIMIT: usize = 267;
    pub const LABEL_LIMIT: usize = 64;
    const FILE: &str = "endpoints.json";
    const LIMIT: usize = 128 * 1024;
    const MAX_ACTIVE: usize = 24;
    const MAX_RECORDS: usize = 256;
    const DB: &str = "org.freedesktop.DBus";
    const DB_PATH: &str = "/org/freedesktop/DBus";

    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct Selector {
        pub handle: String,
        pub revision: u64,
    }

    #[derive(Deserialize, Serialize)]
    #[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
    pub enum Operation {
        Add {
            key: String,
            label: String,
            #[serde(
                serialize_with = "serialize_add_target",
                deserialize_with = "deserialize_add_target"
            )]
            target: String,
        },
        AddPrepared {
            key: String,
            guest: PreparedGuest,
        },
        List,
        Status {
            selector: Selector,
        },
        Open {
            selector: Selector,
        },
        Detach {
            selector: Selector,
        },
        Retire {
            selector: Selector,
        },
        Observe {
            selector: Selector,
            session: String,
        },
        Submit {
            selector: Selector,
            proposal: Box<Proposal>,
            rejoin: bool,
        },
    }

    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct Request {
        pub host: String,
        pub command: Operation,
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum AddTarget {
        Uri(String),
        Pinned(PinnedTarget),
    }

    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct PinnedTarget {
        uri: String,
        viewer_runtime: ViewerRuntimePin,
    }

    // Keep the existing String in native Add callers. On the wire a pin is an
    // object, and the private prefix cannot occur in an admitted endpoint URI.
    fn deserialize_add_target<'de, D: serde::Deserializer<'de>>(
        input: D,
    ) -> std::result::Result<String, D::Error> {
        match AddTarget::deserialize(input)? {
            AddTarget::Uri(uri) if !uri.starts_with('\0') => Ok(uri),
            AddTarget::Uri(_) => Err(serde::de::Error::custom("invalid endpoint URI")),
            AddTarget::Pinned(pinned) => serde_json::to_string(&pinned)
                .map(|json| format!("\0{json}"))
                .map_err(serde::de::Error::custom),
        }
    }

    fn serialize_add_target<S: serde::Serializer>(
        target: &str,
        output: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if let Some(json) = target.strip_prefix('\0') {
            serde_json::from_str::<PinnedTarget>(json)
                .map_err(serde::ser::Error::custom)?
                .serialize(output)
        } else {
            output.serialize_str(target)
        }
    }

    fn target(uri: &str) -> Result<(Protocol, String)> {
        let code = "invalid_endpoint_target";
        let invalid = || Fault::refuse(code);
        require(uri.len() <= TARGET_LIMIT && uri.is_ascii(), code)?;
        let (scheme, address) = uri.split_once("://").ok_or_else(invalid)?;
        let protocol = Protocol::parse(scheme).ok_or_else(invalid)?;
        let (host, port) = address.rsplit_once(':').ok_or_else(invalid)?;
        let host = if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            format!("[{}]", ip.parse::<Ipv6Addr>().map_err(|_| invalid())?)
        } else if let Ok(ip) = host.parse::<Ipv4Addr>() {
            ip.to_string()
        } else {
            require(
                host.len() <= 253
                    && host.as_bytes().iter().any(u8::is_ascii_alphabetic)
                    && host.split('.').all(|label| {
                        !label.is_empty()
                            && label.len() <= 63
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    }),
                code,
            )?;
            host.to_ascii_lowercase()
        };
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|n| *n != 0 && port.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(invalid)?;
        Ok((protocol, format!("{scheme}://{host}:{port}")))
    }

    fn label_ok(label: &str) -> bool {
        !label.trim().is_empty()
            && label.len() <= LABEL_LIMIT
            && label.bytes().all(|b| (b' '..=b'~').contains(&b))
    }

    #[derive(Clone, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct Record {
        pub handle: String,
        pub revision: u64,
        pub label: String,
        pub target: String,
        pub retired: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub guest: Option<PreparedGuest>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        viewer_runtime: Option<ViewerRuntimePin>,
    }

    #[derive(Clone, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct PreparedGuest {
        pub preparation_id: String,
        pub digest: String,
        console: PathBuf,
        protocol: Protocol,
        pid: u32,
        birth: u64,
        inode: u64,
    }

    impl PreparedGuest {
        fn valid(&self) -> bool {
            label_ok(&self.preparation_id)
                && native::digest_form(&self.digest, 64)
                && self.pid > 1
                && self.birth > 0
                && self.inode > 0
                && self.console.is_absolute()
        }

        fn owns_listener(&self) -> Result<bool> {
            if x11::start(self.pid)? != self.birth {
                return Ok(false);
            }
            let listeners = fs::read_to_string("/proc/net/unix")?;
            let console = self
                .console
                .to_str()
                .ok_or_else(|| Fault::refuse("vm_identity_unproved"))?;
            let mut inodes = listeners
                .lines()
                .filter_map(|line| unix_listener_inode(line, console));
            Ok(inodes.next() == Some(self.inode)
                && inodes.next().is_none()
                && process_has_socket(self.pid, self.inode))
        }

        pub(super) fn connect(&self) -> Result<UnixStream> {
            let checked = (|| {
                require(self.valid(), "vm_identity_unproved")?;
                ipc::endpoint(&self.console)?;
                let before = fs::symlink_metadata(&self.console)?;
                require(
                    socket(&before) && self.owns_listener()?,
                    "vm_identity_unproved",
                )?;
                let stream = ipc::connect_local(&self.console)?;
                let peer = rustix::net::sockopt::socket_peercred(&stream)?;
                require(
                    u32::try_from(peer.pid.as_raw_pid()).ok() == Some(self.pid)
                        && peer.uid == getuid()
                        && self.owns_listener()?
                        && identity(&before) == identity(&fs::symlink_metadata(&self.console)?),
                    "vm_identity_unproved",
                )?;
                Ok::<_, Fault>(stream)
            })();
            checked.map_err(|_| Fault::refuse("vm_identity_unproved"))
        }
    }

    fn unix_listener_inode(mut path: &str, console: &str) -> Option<u64> {
        let mut fields = [""; 7];
        // Consume only the kernel fields and keep the socket path verbatim.
        for field in &mut fields {
            (*field, path) = path
                .trim_ascii_start()
                .split_once(|ch: char| ch.is_ascii_whitespace())?;
        }
        let [_, _, _, flags, kind, _, inode] = fields;
        if path != console || kind != "0001" || u32::from_str_radix(flags, 16).ok()? & 0x10000 == 0
        {
            return None;
        }
        inode.parse().ok()
    }

    fn process_has_socket(pid: u32, inode: u64) -> bool {
        let socket = PathBuf::from(format!("socket:[{inode}]"));
        fs::read_dir(format!("/proc/{pid}/fd")).is_ok_and(|mut entries| {
            entries.any(|entry| {
                entry
                    .ok()
                    .and_then(|fd| fs::read_link(fd.path()).ok())
                    .as_ref()
                    == Some(&socket)
            })
        })
    }

    fn viewer_owns_connection(stream: &TcpStream, pid: u32, birth: u64) -> bool {
        fn address(addr: std::io::Result<std::net::SocketAddr>) -> Option<String> {
            let std::net::SocketAddr::V4(addr) = addr.ok()? else {
                return None;
            };
            Some(format!(
                "{:08X}:{:04X}",
                u32::from_ne_bytes(addr.ip().octets()),
                addr.port()
            ))
        }
        let (Some(client), Some(server)) =
            (address(stream.peer_addr()), address(stream.local_addr()))
        else {
            return false;
        };
        fs::read_to_string("/proc/net/tcp").is_ok_and(|table| {
            table.lines().skip(1).any(|line| {
                let mut fields = line.split_whitespace().skip(1);
                fields.next() == Some(client.as_str())
                    && fields.next() == Some(server.as_str())
                    && fields.next() == Some("01")
                    && fields
                        .nth(5)
                        .and_then(|inode| inode.parse().ok())
                        .is_some_and(|inode| process_has_socket(pid, inode))
            })
        }) && x11::start(pid).is_ok_and(|current| current == birth)
    }

    struct ConsoleRelay {
        stop: Arc<AtomicBool>,
        ready: Arc<AtomicBool>,
        thread: Option<thread::JoinHandle<Result<()>>>,
    }

    impl ConsoleRelay {
        fn start(
            listener: TcpListener,
            guest: UnixStream,
            pid: u32,
            birth: u64,
            end: Instant,
        ) -> Result<Self> {
            let stop = Arc::new(AtomicBool::new(false));
            let ready = Arc::new(AtomicBool::new(false));
            let (stopping, connected) = (stop.clone(), ready.clone());
            listener.set_nonblocking(true)?;
            let thread = thread::Builder::new()
                .name("prepared-console".into())
                .spawn(move || {
                    let viewer = loop {
                        if stopping.load(Ordering::Acquire) || Instant::now() >= end {
                            return Err(Fault::refuse("viewer_not_ready"));
                        }
                        match listener.accept() {
                            Ok((socket, _)) if viewer_owns_connection(&socket, pid, birth) => {
                                break socket;
                            }
                            Ok(_) => (),
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => (),
                            Err(error) => return Err(error.into()),
                        }
                        thread::sleep(Duration::from_millis(10));
                    };
                    // One-use listener. The upstream is the socket authenticated
                    // before launch, with no reconnect path.
                    drop(listener);
                    guest.set_nonblocking(true)?;
                    viewer.set_nonblocking(true)?;
                    Builder::new_current_thread()
                        .enable_all()
                        .build()?
                        .block_on(async {
                            let mut guest = tokio::net::UnixStream::from_std(guest)?;
                            let mut viewer = tokio::net::TcpStream::from_std(viewer)?;
                            connected.store(true, Ordering::Release);
                            let mut copy = std::pin::pin!(tokio::io::copy_bidirectional(
                                &mut viewer,
                                &mut guest
                            ));
                            while !stopping.load(Ordering::Acquire) {
                                if let Ok(result) =
                                    tokio::time::timeout(Duration::from_millis(100), &mut copy)
                                        .await
                                {
                                    result?;
                                    break;
                                }
                            }
                            Ok(())
                        })
                })?;
            Ok(Self {
                stop,
                ready,
                thread: Some(thread),
            })
        }

        fn ready(&self) -> bool {
            self.ready.load(Ordering::Acquire)
                && self
                    .thread
                    .as_ref()
                    .is_some_and(|thread| !thread.is_finished())
        }
    }

    impl Drop for ConsoleRelay {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    #[derive(Clone, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct Row {
        key: String,
        record: Record,
    }

    #[derive(Clone, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct Records {
        version: u8,
        rows: Vec<Row>,
    }

    fn identity(m: &Metadata) -> (u64, u64) {
        (m.dev(), m.ino())
    }

    fn mine(m: &Metadata) -> bool {
        m.uid() == getuid().as_raw()
    }

    fn socket(m: &Metadata) -> bool {
        m.file_type().is_socket() && mine(m)
    }

    /// Read an owned private file of at most `LIMIT` bytes without following links.
    fn read_private(dir: &File, name: &str, code: &str) -> Result<Option<(Metadata, Vec<u8>)>> {
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW;
        let file = match fd::openat(dir, name, flags, Mode::empty()) {
            Ok(file) => File::from(file),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(_) => return Err(Fault::refuse(code)),
        };
        let m = file.metadata()?;
        require(
            m.is_file()
                && mine(&m)
                && m.mode() & 0o7777 == 0o600
                && m.nlink() == 1
                && m.len() <= LIMIT as u64,
            code,
        )?;
        let mut bytes = vec![];
        file.take(LIMIT as u64 + 1).read_to_end(&mut bytes)?;
        Ok(Some((m, bytes)))
    }

    /// Whether the bridge exists. A present bridge must be an owned socket.
    fn bridge_socket(path: &Path) -> Result<bool> {
        match fs::symlink_metadata(path) {
            Ok(m) => require(socket(&m), "invalid_viewer_bridge").map(|()| true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    #[derive(PartialEq)]
    struct Snapshot {
        identity: (u64, u64),
        records: Records,
    }

    pub(crate) struct Store {
        dir: File,
        path: PathBuf,
        snapshot: Option<Snapshot>,
        commit_pending: Cell<bool>,
    }

    impl Store {
        pub(crate) fn new(path: &Path) -> Result<Self> {
            let mut store = Self {
                dir: native::open(path)?,
                path: path.into(),
                snapshot: None,
                commit_pending: Cell::new(false),
            };
            store.snapshot = store.read()?;
            if store.snapshot.is_some() {
                store.dir.sync_all()?;
            }
            Ok(store)
        }

        fn read(&self) -> Result<Option<Snapshot>> {
            let m = self.dir.metadata()?;
            require(
                m.is_dir()
                    && mine(&m)
                    && m.mode() & 0o7777 == 0o700
                    && identity(&m) == identity(&fs::symlink_metadata(&self.path)?),
                "endpoint_directory_changed",
            )?;
            let Some((m, bytes)) = read_private(&self.dir, FILE, "invalid_endpoint_store")? else {
                return Ok(None);
            };
            let corrupt = "corrupt_endpoint_store";
            let (sha, records): (String, Records) =
                serde_json::from_slice(&bytes).map_err(|_| Fault::refuse(corrupt))?;
            let (mut handles, mut keys) = (HashSet::new(), HashSet::new());
            require(
                bytes.len() as u64 == m.len()
                    && records.version == 1
                    && records.rows.len() <= MAX_RECORDS
                    && records.rows.iter().filter(|r| !r.record.retired).count() <= MAX_ACTIVE
                    && records.rows.iter().all(|r| {
                        native::digest_form(&r.key, 48)
                            && keys.insert(&r.key)
                            && native::digest_form(&r.record.handle, 48)
                            && handles.insert(&r.record.handle)
                            && r.record.revision == if r.record.retired { 2 } else { 1 }
                            && label_ok(&r.record.label)
                            && if let Some(guest) = &r.record.guest {
                                r.record.target.is_empty()
                                    && guest.valid()
                                    && r.record.viewer_runtime.is_none()
                            } else {
                                target(&r.record.target)
                                    .is_ok_and(|(_, uri)| uri == r.record.target)
                                    && r.record
                                        .viewer_runtime
                                        .as_ref()
                                        .is_none_or(ViewerRuntimePin::valid)
                            }
                    })
                    && hex(&Sha256::digest(serde_json::to_vec(&records)?)) == sha,
                corrupt,
            )?;
            if self.commit_pending.get() {
                require(
                    bytes == serde_json::to_vec(&(&sha, &records))?,
                    "endpoint_store_changed",
                )?;
            }
            Ok(Some(Snapshot {
                identity: identity(&m),
                records,
            }))
        }

        fn rows(&self) -> Result<&[Row]> {
            require(self.read()? == self.snapshot, "endpoint_store_changed")?;
            if self.commit_pending.get() {
                self.sync_publication()?;
            }
            Ok(self
                .snapshot
                .as_ref()
                .map_or(&[], |s| s.records.rows.as_slice()))
        }

        fn sync_publication(&self) -> Result<()> {
            self.dir.sync_all().map_err(|e| Fault {
                rc: 1,
                code: "endpoint_commit_uncertain".into(),
                detail: e.to_string(),
            })?;
            self.commit_pending.set(false);
            Ok(())
        }

        fn publish(&mut self, rows: Vec<Row>) -> Result<()> {
            let records = Records { version: 1, rows };
            let bytes = serde_json::to_vec(&(
                hex(&Sha256::digest(serde_json::to_vec(&records)?)),
                &records,
            ))?;
            require(bytes.len() <= LIMIT, "endpoint_capacity")?;
            let stage = format!(".endpoint-{}", token()?);
            let mut file = File::from(fd::openat(
                &self.dir,
                &*stage,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )?);
            let write = (|| -> Result<_> {
                file.write_all(&bytes)?;
                file.sync_all()?;
                let identity = identity(&file.metadata()?);
                self.rows()?;
                if self.snapshot.is_none() {
                    fd::renameat_with(
                        &self.dir,
                        &*stage,
                        &self.dir,
                        FILE,
                        fd::RenameFlags::NOREPLACE,
                    )?;
                } else {
                    fd::renameat(&self.dir, &*stage, &self.dir, FILE)?;
                }
                Ok(identity)
            })();
            if write.is_err() {
                fd::unlinkat(&self.dir, &*stage, AtFlags::empty()).map_err(Fault::cleanup)?;
            }
            self.snapshot = Some(Snapshot {
                identity: write?,
                records,
            });
            self.commit_pending.set(true);
            self.sync_publication()
        }

        pub(crate) fn add(
            &mut self,
            key: String,
            label: String,
            uri: String,
            guest: Option<PreparedGuest>,
        ) -> Result<Record> {
            require(native::digest_form(&key, 48), "invalid_create_key")?;
            require(label_ok(&label), "invalid_endpoint_label")?;
            let (uri, viewer_runtime) = if let Some(json) = uri.strip_prefix('\0') {
                let pinned: PinnedTarget =
                    serde_json::from_str(json).map_err(|_| Fault::refuse(RUNTIME_INVALID))?;
                require(
                    guest.is_none()
                        && pinned.viewer_runtime.valid()
                        && pinned.viewer_runtime.fits_reply(),
                    RUNTIME_INVALID,
                )?;
                (pinned.uri, Some(pinned.viewer_runtime))
            } else {
                (uri, None)
            };
            let target = if let Some(guest) = &guest {
                require(guest.valid() && uri.is_empty(), "vm_identity_unproved")?;
                uri
            } else {
                target(&uri)?.1
            };
            let rows = self.rows()?;
            if let Some(saved) = rows.iter().find(|r| r.key == key) {
                require(
                    saved.record.label == label
                        && saved.record.target == target
                        && saved.record.guest == guest
                        && saved.record.viewer_runtime == viewer_runtime,
                    "endpoint_create_conflict",
                )?;
                return Ok(saved.record.clone());
            }
            require(
                rows.len() < MAX_RECORDS
                    && rows.iter().filter(|r| !r.record.retired).count() < MAX_ACTIVE,
                "endpoint_capacity",
            )?;
            let handle = token()?;
            require(
                !rows.iter().any(|r| r.record.handle == handle),
                "endpoint_handle_collision",
            )?;
            let record = Record {
                handle,
                revision: 1,
                label,
                target,
                retired: false,
                guest,
                viewer_runtime,
            };
            let row = Row {
                key,
                record: record.clone(),
            };
            self.publish([rows, &[row]].concat())?;
            Ok(record)
        }

        pub(crate) fn list(&self) -> Result<Vec<Record>> {
            Ok(self
                .rows()?
                .iter()
                .filter(|r| !r.record.retired)
                .map(|r| {
                    // Keep the list bounded. Add, status and open return the full record.
                    let mut record = r.record.clone();
                    record.viewer_runtime = None;
                    record
                })
                .collect())
        }

        fn selected(&self, selector: &Selector) -> Result<(&[Row], usize)> {
            require(
                native::digest_form(&selector.handle, 48),
                "invalid_endpoint_handle",
            )?;
            let rows = self.rows()?;
            let index = rows
                .iter()
                .position(|r| r.record.handle == selector.handle)
                .ok_or_else(|| Fault::refuse("unknown_endpoint"))?;
            require(
                rows[index].record.revision == selector.revision,
                "stale_endpoint_revision",
            )?;
            Ok((rows, index))
        }

        pub(crate) fn select(&self, selector: &Selector) -> Result<&Record> {
            let (rows, index) = self.selected(selector)?;
            Ok(&rows[index].record)
        }

        pub(crate) fn retire(&mut self, selector: &Selector) -> Result<Record> {
            let (rows, index) = self.selected(selector)?;
            let mut record = rows[index].record.clone();
            if record.retired {
                return Ok(record);
            }
            record.retired = true;
            record.revision += 1;
            let mut rows = rows.to_vec();
            rows[index].record = record.clone();
            self.publish(rows)?;
            Ok(record)
        }
    }

    #[derive(Clone, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct ViewerRuntimePin {
        library_dirs: Vec<String>,
        data_dirs: Vec<String>,
        manifest_sha256: String,
    }

    const RUNTIME_INVALID: &str = "invalid_viewer_runtime";
    const RUNTIME_MISMATCH: &str = "viewer_runtime_pin_mismatch";

    impl ViewerRuntimePin {
        fn fits_reply(&self) -> bool {
            // Leave room for the rest of the record and the viewer binding.
            serde_json::to_vec(self).is_ok_and(|config| config.len() <= ipc::result_room() / 2)
        }

        fn valid(&self) -> bool {
            native::digest_form(&self.manifest_sha256, 64)
                && self.library_dirs.iter().chain(&self.data_dirs).all(|path| {
                    !path
                        .bytes()
                        .any(|b| b < 32 || matches!(b, b':' | b';' | b'$'))
                        && path.strip_prefix('/').is_some_and(|tail| {
                            tail.is_empty()
                                || tail.split('/').all(|part| !matches!(part, "" | "." | ".."))
                        })
                })
        }

        fn verify(&self, live: impl Fn() -> Result<()>) -> Result<()> {
            let mut rows = Vec::new();
            for (kind, dirs) in [
                ("library_dirs", &self.library_dirs),
                ("data_dirs", &self.data_dirs),
            ] {
                for (index, path) in dirs.iter().enumerate() {
                    runtime_entries(
                        Path::new(path),
                        format!("{kind}/{index}"),
                        true,
                        &mut rows,
                        &live,
                    )?;
                }
            }
            rows.sort_unstable();
            // Match the prepared-VM manifest's compact JSON with ASCII escapes.
            let mut manifest = String::new();
            for ch in serde_json::to_string(&rows)?.chars() {
                if ch < '\u{7f}' {
                    manifest.push(ch);
                } else {
                    for unit in ch.encode_utf16(&mut [0; 2]) {
                        manifest.push_str(&format!(r"\u{unit:04x}"));
                    }
                }
            }
            live()?;
            native::check_pin(manifest.as_bytes(), &self.manifest_sha256, RUNTIME_MISMATCH)
        }
    }

    fn runtime_stamp(meta: &Metadata) -> (u64, u64, u64, i64, i64) {
        (
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.ctime(),
            meta.ctime_nsec(),
        )
    }

    fn runtime_entries(
        path: &Path,
        relative: String,
        root: bool,
        rows: &mut Vec<(String, String)>,
        live: &impl Fn() -> Result<()>,
    ) -> Result<()> {
        live()?;
        let before = fs::symlink_metadata(path).map_err(|_| Fault::refuse(RUNTIME_INVALID))?;
        require(
            mine(&before)
                && before.mode() & 0o022 == 0
                && (before.is_dir() || (!root && before.is_file())),
            RUNTIME_INVALID,
        )?;
        let mut file = native::open(path).map_err(|_| Fault::refuse(RUNTIME_INVALID))?;
        let stamp = runtime_stamp(&before);
        require(runtime_stamp(&file.metadata()?) == stamp, RUNTIME_MISMATCH)?;
        if before.is_dir() {
            for entry in fd::Dir::read_from(&file)? {
                let entry = entry?;
                let name = entry
                    .file_name()
                    .to_str()
                    .map_err(|_| Fault::refuse(RUNTIME_INVALID))?;
                if !matches!(name, "." | "..") {
                    runtime_entries(
                        &path.join(name),
                        format!("{relative}/{name}"),
                        false,
                        rows,
                        live,
                    )?;
                }
            }
        } else {
            rows.push((relative, runtime_digest(&mut file, live)?));
        }
        require(
            runtime_stamp(&file.metadata()?) == stamp
                && fs::symlink_metadata(path).is_ok_and(|current| runtime_stamp(&current) == stamp),
            RUNTIME_MISMATCH,
        )
    }

    fn runtime_digest(file: &mut File, live: &impl Fn() -> Result<()>) -> Result<String> {
        let mut hash = Sha256::new();
        let mut buf = [0; 32 * 1024];
        loop {
            live()?;
            let n = file.read(&mut buf)?;
            if n == 0 {
                return Ok(hex(&hash.finalize()));
            }
            hash.update(&buf[..n]);
        }
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ViewerRuntime {
        registration_digest: String,
        library_dirs: Vec<String>,
        data_dirs: Vec<String>,
    }

    impl ViewerRuntime {
        fn read(work: &Path, guest: &PreparedGuest) -> Result<Option<Self>> {
            let code = "invalid_viewer_runtime";
            let file = read_private(&native::open(work)?, "viewer-runtime.json", code)?;
            let Some((m, bytes)) = file else {
                return Ok(None);
            };
            let config: Self = serde_json::from_slice(&bytes).map_err(|_| Fault::refuse(code))?;
            require(
                bytes.len() as u64 == m.len() && config.registration_digest == guest.digest,
                code,
            )?;
            Ok(Some(config))
        }

        fn apply(
            command: &mut Command,
            library_dirs: &[String],
            data_dirs: &[String],
        ) -> Result<()> {
            let invalid = || Fault::refuse(RUNTIME_INVALID);
            if !library_dirs.is_empty() {
                let libraries = std::env::join_paths(library_dirs).map_err(|_| invalid())?;
                command.env("LD_LIBRARY_PATH", libraries);
            }
            let data =
                std::env::join_paths(data_dirs.iter().map(String::as_str).chain(["/usr/share"]))
                    .map_err(|_| invalid())?;
            command.env("XDG_DATA_DIRS", data);
            Ok(())
        }
    }

    pub struct Launch {
        file: File,
        qualified: Metadata,
        digest: String,
        pub(crate) display: String,
        auth: PathBuf,
        session_bus: PathBuf,
    }

    impl Launch {
        pub fn new(
            file: File,
            qualified: Metadata,
            digest: String,
            display: String,
            auth: PathBuf,
            session_bus: PathBuf,
        ) -> Result<Self> {
            x11::display_number(&display)?;
            ipc::endpoint(&auth)?;
            ipc::endpoint(&session_bus)?;
            Ok(Self {
                file,
                qualified,
                digest,
                display,
                auth,
                session_bus,
            })
        }

        pub(crate) fn prepare(
            &self,
            work: &Path,
            record: &Record,
            end: Instant,
            stop: &AtomicBool,
            staged: &mut Option<ViewerChild>,
        ) -> Result<(ViewerChild, provider::Registration)> {
            let guest = record.guest.as_ref();
            let prepared_runtime = guest
                .map(|g| ViewerRuntime::read(work, g))
                .transpose()?
                .flatten();
            let viewer_runtime = if let Some(pin) = &record.viewer_runtime {
                pin.verify(|| {
                    require(!stop.load(Ordering::Acquire), "host_stopping")?;
                    require(Instant::now() < end, "deadline")
                })?;
                Some((&pin.library_dirs, &pin.data_dirs))
            } else {
                prepared_runtime
                    .as_ref()
                    .map(|config| (&config.library_dirs, &config.data_dirs))
            };
            let relay = guest
                .map(|guest| {
                    let upstream = guest.connect()?;
                    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
                    Ok::<_, Fault>((listener, upstream))
                })
                .transpose()?;
            let (protocol, uri) = if let Some((listener, _)) = &relay {
                let protocol = guest.unwrap().protocol;
                (
                    protocol,
                    format!("{}://{}", protocol.scheme(), listener.local_addr()?),
                )
            } else {
                target(&record.target)?
            };
            let n = x11::display_number(&self.display)?;
            let x = x11::connect(n, &x11::cookie(&self.auth, n)?, None)?;
            let runtime = Builder::new_current_thread().enable_all().build()?;
            let socket = bounded(&runtime, async {
                let bus = connect(&self.session_bus).await?;
                let ab = "org.a11y.Bus";
                let a: String = call(&bus, ab, "/org/a11y/bus", ab, "GetAddress", &()).await?;
                let path = a
                    .strip_prefix("unix:path=")
                    .and_then(|a| a.split(',').next())
                    .ok_or_else(|| Fault::refuse("invalid_ax_socket"))?;
                Ok(PathBuf::from(path))
            })?;
            let bus = bounded(&runtime, connect(&socket))?;
            let bus_id: String = bounded(&runtime, call(&bus, DB, DB_PATH, DB, "GetId", &()))?;
            let run = token()?;
            let meta = self.file.metadata()?;
            require(
                identity(&meta) == identity(&self.qualified)
                    && meta.ctime() == self.qualified.ctime()
                    && meta.ctime_nsec() == self.qualified.ctime_nsec(),
                "viewer_file_changed",
            )?;
            let resident = std::process::id();
            let resident_start = x11::start(resident)?.to_string();
            let mut viewer = ViewerChild::stage(work, &run)?;
            let bridge = viewer.bridge.clone();
            let result = (|| {
                let mut stable = None;
                let mut command = Command::new(format!("/proc/self/fd/{}", self.file.as_raw_fd()));
                command
                    .arg0("remote-viewer")
                    .args(["--zoom=70", &uri])
                    .current_dir(work)
                    .env("DISPLAY", &self.display)
                    .env("XAUTHORITY", &self.auth)
                    .env("GDK_BACKEND", "x11")
                    .env_remove("WAYLAND_DISPLAY")
                    .env_remove("NO_AT_BRIDGE")
                    .env_remove("SPICE_PROXY")
                    .env("GTK_A11Y", "1")
                    .env(
                        "DBUS_SESSION_BUS_ADDRESS",
                        crate::environment::bus_address(&self.session_bus),
                    )
                    .env(
                        "AT_SPI_BUS_ADDRESS",
                        format!("unix:path={}", socket.display()),
                    )
                    .env("STANDPOINT_VIEWPORT_SOCKET", &bridge)
                    .env("STANDPOINT_VIEWPORT_RESIDENT", resident.to_string())
                    .env("STANDPOINT_VIEWPORT_RESIDENT_START", &resident_start)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                if guest.is_some() || viewer_runtime.is_some() {
                    command
                        .env_remove("LD_LIBRARY_PATH")
                        .env_remove("XDG_DATA_DIRS");
                }
                if let Some((libraries, data)) = viewer_runtime {
                    ViewerRuntime::apply(&mut command, libraries, data)?;
                }
                let child = command.spawn()?;
                let child = viewer.child.insert(child);
                let pid = child.id();
                let start_time = x11::start(pid)?;
                require(
                    identity(&fs::metadata(format!("/proc/{pid}/exe"))?) == identity(&meta),
                    "viewer_file_changed",
                )?;
                if let Some((listener, upstream)) = relay {
                    viewer.relay = Some(ConsoleRelay::start(
                        listener, upstream, pid, start_time, end,
                    )?);
                }
                let polled = poll_startup(
                    end,
                    stop,
                    Duration::from_millis(50),
                    || Ok(child.try_wait()?.is_some()),
                    |ready| {
                        if viewer.relay.as_ref().is_some_and(|relay| !relay.ready()) {
                            return Ok(Probe::Pending);
                        }
                        if !bridge_socket(&bridge)? {
                            return Ok(Probe::Pending);
                        }
                        let Some(limit) = probe_limit(ready) else {
                            return Ok(Probe::Pending);
                        };
                        let owners: Vec<String> = bounded_for(
                            &runtime,
                            limit,
                            call(&bus, DB, DB_PATH, DB, "ListNames", &()),
                        )?;
                        require(owners.len() <= 128, "viewer_bus_capacity")?;
                        let Some(limit) = probe_limit(ready) else {
                            return Ok(Probe::Pending);
                        };
                        let app = bounded_for(&runtime, limit, async {
                            let by_pid = "GetConnectionUnixProcessID";
                            for name in owners.into_iter().filter(|name| name.starts_with(':')) {
                                let owner = call::<u32, _>(&bus, DB, DB_PATH, DB, by_pid, &name);
                                if owner.await.is_ok_and(|owner| owner == pid) {
                                    return Ok(Some(name));
                                }
                            }
                            Ok(None)
                        })?;
                        let Some(app) = app else {
                            return Ok(Probe::Pending);
                        };
                        let Some(limit) = probe_limit(ready) else {
                            return Ok(Probe::Pending);
                        };
                        x11::deadline(ready.min(Instant::now() + limit));
                        let mut windows = x
                            .query_tree(x11::root(&x))?
                            .reply()?
                            .children
                            .into_iter()
                            .filter_map(|id| x11::witness(&x, id, pid, start_time).ok())
                            .filter(|w| w.class == "remote-viewer\0Remote-viewer\0");
                        let Some(w) = windows.next() else {
                            return Ok(Probe::Pending);
                        };
                        require(windows.next().is_none(), "viewer_window_ambiguous")?;
                        let registration = Registration {
                            run: run.clone(),
                            socket: socket.clone(),
                            bus_id: bus_id.clone(),
                            app,
                            executable_sha256: self.digest.clone(),
                            protocol,
                            bridge: Some(bridge.clone()),
                            selected_target: Some(uri.clone()),
                        };
                        let Some(limit) = probe_limit(ready) else {
                            return Ok(Probe::Pending);
                        };
                        // GTK can show a connecting screen or transient node before the guest widget.
                        let widget =
                            match bounded_for(&runtime, limit, registration.widget(&bus, &w)) {
                                Ok(widget) => widget,
                                Err(error)
                                    if guest.is_some() && error.code == "viewer_widget_bounds" =>
                                {
                                    stable = None;
                                    return Ok(Probe::Pending);
                                }
                                Err(error) => return Ok(Probe::WidgetFault(error)),
                            };
                        if guest.is_some() {
                            // A booting guest can resize its console. Attach only after
                            // consecutive witnesses agree for the whole settle window.
                            let shape = (w.clone(), widget.path, widget.rect);
                            let now = Instant::now();
                            match &stable {
                                Some((last, since)) if *last == shape => {
                                    if now.duration_since(*since) < Duration::from_secs(4) {
                                        return Ok(Probe::Pending);
                                    }
                                }
                                _ => {
                                    stable = Some((shape, now));
                                    return Ok(Probe::Pending);
                                }
                            }
                        }
                        Ok(Probe::Ready(provider::Registration::RemoteViewer {
                            surface: provider::Surface {
                                display: self.display.clone(),
                                xauthority: self.auth.clone(),
                                xid: w.xid,
                                pid,
                                start_time,
                            },
                            viewer: registration,
                            required: [provider::Capability::GuestGesture].into_iter().collect(),
                        }))
                    },
                );
                x11::deadline(end);
                polled
            })();
            match result {
                Ok(registration) => Ok((viewer, registration)),
                // The caller owes the teardown of a viewer it did not receive.
                Err(error) => {
                    *staged = Some(viewer);
                    Err(error)
                }
            }
        }
    }

    pub(super) enum Probe<T> {
        Pending,
        Ready(T),
        WidgetFault(Fault),
    }

    pub(super) fn probe_limit(ready: Instant) -> Option<Duration> {
        let left = ready.saturating_duration_since(Instant::now());
        (!left.is_zero()).then(|| left.min(Duration::from_secs(3)))
    }

    pub(super) fn poll_startup<T>(
        end: Instant,
        stop: &AtomicBool,
        step: Duration,
        mut exited: impl FnMut() -> Result<bool>,
        mut probe: impl FnMut(Instant) -> Result<Probe<T>>,
    ) -> Result<T> {
        let ready = end.checked_sub(Duration::from_secs(2)).unwrap_or(end);
        while !stop.load(Ordering::Acquire) && Instant::now() < ready {
            require(!exited()?, "viewer_exited")?;
            match probe(ready) {
                Ok(Probe::Ready(value)) => {
                    if stop.load(Ordering::Acquire) || Instant::now() >= ready {
                        break;
                    }
                    return Ok(value);
                }
                Ok(Probe::Pending) => {}
                Err(e) | Ok(Probe::WidgetFault(e))
                    if e.code == "ax_deadline" && Instant::now() >= ready =>
                {
                    break;
                }
                Ok(Probe::WidgetFault(e))
                    if matches!(
                        e.code.as_str(),
                        "viewer_widget_missing"
                            | "viewer_window_ambiguous"
                            | "viewer_window_mismatch"
                            | "ax_defunct"
                            | "runtime"
                    ) => {}
                Err(e) | Ok(Probe::WidgetFault(e)) => return Err(e),
            }
            let left = ready.saturating_duration_since(Instant::now());
            if left.is_zero() || stop.load(Ordering::Acquire) {
                break;
            }
            thread::sleep(step.min(left));
        }
        Err(Fault::refuse("viewer_not_ready"))
    }

    pub(crate) struct ViewerChild {
        child: Option<Child>,
        relay: Option<ConsoleRelay>,
        bridge: PathBuf,
        directory: PathBuf,
        identity: (u64, u64),
        closed: bool,
    }

    impl ViewerChild {
        fn stage(work: &Path, run: &str) -> Result<Self> {
            let directory = work.join(format!("e-{}", &run[..16]));
            let bridge = directory.join("bridge");
            require(bridge.as_os_str().len() < 108, "invalid_viewer_bridge")?;
            fs::DirBuilder::new().mode(0o700).create(&directory)?;
            let meta = fs::symlink_metadata(&directory).map_err(Fault::cleanup)?;
            require(meta.is_dir() && mine(&meta), "viewer_directory_changed")
                .map_err(Fault::cleanup)?;
            if meta.mode() & 0o7777 != 0o700 {
                // Without owner search the directory hides its bridge from `close`.
                fs::remove_dir(&directory).map_err(Fault::cleanup)?;
                return Err(Fault::refuse("invalid_viewer_directory_mode"));
            }
            Ok(Self {
                child: None,
                relay: None,
                bridge,
                identity: identity(&meta),
                directory,
                closed: false,
            })
        }

        pub(crate) fn close(&mut self) -> Result<()> {
            if self.closed {
                return Ok(());
            }
            (|| -> Result<()> {
                drop(self.relay.take());
                if let Some(child) = &mut self.child
                    && child.try_wait()?.is_none()
                {
                    // The unreaped direct child pins its PID until it has exited.
                    require(child.id() > 1, "invalid_viewer_child")?;
                    child.kill()?;
                    let end = Instant::now() + Duration::from_secs(2);
                    while child.try_wait()?.is_none() {
                        require(Instant::now() < end, "viewer_termination_unproved")?;
                        thread::sleep(Duration::from_millis(10));
                    }
                }
                require(
                    identity(&fs::symlink_metadata(&self.directory)?) == self.identity,
                    "viewer_directory_changed",
                )?;
                if bridge_socket(&self.bridge)? {
                    fs::remove_file(&self.bridge)?;
                }
                fs::remove_dir(&self.directory)?;
                self.closed = true;
                Ok(())
            })()
            .map_err(Fault::cleanup)
        }

        pub(crate) fn console_live(&self, guest: Option<&PreparedGuest>) -> bool {
            guest.is_none_or(|guest| {
                self.relay.as_ref().is_some_and(ConsoleRelay::ready)
                    && x11::start(guest.pid).is_ok_and(|birth| birth == guest.birth)
            })
        }
    }

    impl Drop for ViewerChild {
        fn drop(&mut self) {
            if let Err(e) = self.close() {
                eprintln!("{e}");
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn mu25_legacy_and_prepared_viewer_runtime_keep_their_bindings() {
        use std::os::unix::fs::OpenOptionsExt;

        let work = std::env::temp_dir().join(token().unwrap());
        fs::DirBuilder::new().mode(0o700).create(&work).unwrap();
        let mut store = Store::new(&work).unwrap();
        let legacy = store
            .add(
                "ab".repeat(24),
                "Legacy".into(),
                "vnc://127.0.0.1:5904".to_owned(),
                None,
            )
            .unwrap();
        let store = Store::new(&work).unwrap();
        let saved = serde_json::to_value(&store.list().unwrap()[0]).unwrap();
        assert_eq!(
            saved,
            serde_json::json!({
                "handle": legacy.handle, "revision": 1, "label": "Legacy",
                "target": "vnc://127.0.0.1:5904", "retired": false
            })
        );

        let mut guest = PreparedGuest {
            preparation_id: "guest".into(),
            digest: "ab".repeat(32),
            console: work.join("guest.sock"),
            protocol: Protocol::Vnc,
            pid: 2,
            birth: 1,
            inode: 1,
        };
        let config = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(work.join("viewer-runtime.json"))
            .unwrap();
        serde_json::to_writer(config, &serde_json::json!({
            "registration_digest": guest.digest, "library_dirs": ["/private/lib"], "data_dirs": []
        })).unwrap();
        assert_eq!(
            ViewerRuntime::read(&work, &guest)
                .unwrap()
                .unwrap()
                .library_dirs,
            ["/private/lib"]
        );
        guest.digest = "cd".repeat(32);
        assert_eq!(
            ViewerRuntime::read(&work, &guest).err().unwrap().code,
            "invalid_viewer_runtime"
        );
        fs::remove_dir_all(&work).unwrap();
    }

    #[cfg(test)]
    #[test]
    fn mu25_saved_viewer_runtime_is_bound_and_checked_before_launch() {
        use std::os::unix::fs::PermissionsExt;

        let work = std::env::temp_dir().join(token().unwrap());
        let libraries = work.join("lib");
        let library = libraries.join("lib-😀.so");
        let bytes = b"private library";
        let manifest = format!(
            r#"[["library_dirs/0/lib-\ud83d\ude00.so","{}"]]"#,
            hex(&Sha256::digest(bytes))
        );
        let mut request = serde_json::json!({
            "op": "add", "key": "ab".repeat(24), "label": "Pinned",
            "target": {"uri": "vnc://127.0.0.1:5904", "viewer_runtime": {
                "library_dirs": [libraries], "data_dirs": [],
                "manifest_sha256": hex(&Sha256::digest(manifest))
            }}
        });
        let command = serde_json::from_value(request.clone()).unwrap();
        assert_eq!(serde_json::to_value(&command).unwrap(), request);
        let Operation::Add { key, label, target } = command else {
            unreachable!()
        };
        fs::DirBuilder::new().mode(0o700).create(&work).unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&libraries)
            .unwrap();
        fs::write(&library, bytes).unwrap();
        fs::set_permissions(&library, fs::Permissions::from_mode(0o600)).unwrap();
        let mut store = Store::new(&work).unwrap();
        let record = store.add(key, label, target, None).unwrap();
        let selector = Selector {
            handle: record.handle,
            revision: record.revision,
        };
        let mut store = Store::new(&work).unwrap();
        let selected = store.select(&selector).unwrap();
        assert!(store.list().unwrap()[0].viewer_runtime.is_none());
        assert_eq!(
            serde_json::to_value(selected).unwrap()["viewer_runtime"],
            request["target"]["viewer_runtime"]
        );
        selected
            .viewer_runtime
            .as_ref()
            .unwrap()
            .verify(|| Ok(()))
            .unwrap();
        request["target"]["viewer_runtime"]["manifest_sha256"] = serde_json::json!("cd".repeat(32));
        let Operation::Add { key, label, target } = serde_json::from_value(request).unwrap() else {
            unreachable!()
        };
        let conflict = store.add(key, label, target, None).err().unwrap();
        assert_eq!(conflict.code, "endpoint_create_conflict");

        fs::write(&library, b"changed after add").unwrap();
        let file = File::open(&library).unwrap();
        let launch = Launch {
            qualified: file.metadata().unwrap(),
            file,
            digest: String::new(),
            display: String::new(),
            auth: work.join("unused-xauth"),
            session_bus: work.join("unused-bus"),
        };
        let mut staged = None;
        let error = launch
            .prepare(
                &work,
                store.select(&selector).unwrap(),
                Instant::now() + Duration::from_secs(2),
                &AtomicBool::new(false),
                &mut staged,
            )
            .err()
            .unwrap();
        assert_eq!(error.code, "viewer_runtime_pin_mismatch");
        assert!(staged.is_none());
        store.retire(&selector).unwrap();
        assert_eq!(
            store.select(&selector).err().unwrap().code,
            "stale_endpoint_revision"
        );
        fs::remove_dir_all(&work).unwrap();
    }

    #[cfg(test)]
    #[test]
    fn prepared_console_parses_padded_listener_inode() {
        let console = "/tmp/guest  console.sock";
        let listener =
            format!("0000000000000000: 00000002 00000000 00010000 0001 01    42 {console}");
        assert_eq!(unix_listener_inode(&listener, console), Some(42));
        assert_eq!(
            unix_listener_inode(&listener, "/tmp/guest console.sock"),
            None
        );
        assert_eq!(
            unix_listener_inode(&listener.replace("00010000", "00000000"), console),
            None
        );
    }
}
