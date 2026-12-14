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
use std::{collections::HashSet, fs, path::PathBuf};
use tokio::runtime::{Builder, Runtime};
use zbus::Connection;

const ROOT: &str = "/org/a11y/atspi/accessible/root";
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
    let bad = || Fault::refuse("viewer_arguments");
    let mut args = raw.strip_suffix(&[0]).ok_or_else(bad)?.split(|&c| c == 0);
    require(
        !args.next().unwrap_or_default().is_empty(),
        "viewer_arguments",
    )?;
    let first = args.next().ok_or_else(bad)?;
    let uri = if let Some(value) = first.strip_prefix(b"--zoom=") {
        let zoom = std::str::from_utf8(value)
            .ok()
            .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|s| s.parse::<u16>().ok());
        require(
            zoom.is_some_and(|n| (10..=400).contains(&n)),
            "viewer_arguments",
        )?;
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
        "viewer_arguments",
    )?;
    require(
        matches!(
            (scheme, protocol),
            ("vnc", Protocol::Vnc) | ("spice", Protocol::Spice)
        ),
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
            self.executable_sha256.len() == 64
                && self
                    .executable_sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "viewer_binary_digest",
        )
    }

    async fn widget(&self, bus: &Connection, w: &Witness) -> Result<Widget> {
        identity(bus, &self.bus_id, &self.app, w.pid).await?;
        let windows = children(bus, &self.app, ROOT).await?;
        let [window] = windows.as_slice() else {
            return Err(Fault::refuse("viewer_window_ambiguous"));
        };
        let mut stack = vec![window.clone()];
        let mut seen = HashSet::new();
        let mut found = None;
        while let Some(node) = stack.pop() {
            require(seen.insert(node.clone()), "ax_tree_incomplete")?;
            let path = node.path_as_str();
            let states: StateSet = call(bus, &self.app, path, ACCESSIBLE, "GetState", &()).await?;
            require(!states.contains(State::Defunct), "ax_defunct")?;
            let role: u32 = call(bus, &self.app, path, ACCESSIBLE, "GetRole", &()).await?;
            if node == *window
                || role == Role::DrawingArea as u32 && states.contains(State::Showing)
            {
                let rect: Rect = call(
                    bus,
                    &self.app,
                    path,
                    "org.a11y.atspi.Component",
                    "GetExtents",
                    &0u32,
                )
                .await?;
                let (wx, wy, ww, wh) = (
                    i32::from(w.x),
                    i32::from(w.y),
                    i32::from(w.width),
                    i32::from(w.height),
                );
                if node == *window {
                    require(
                        role == Role::Frame as u32
                            && states.contains(State::Showing)
                            && rect == (wx, wy, ww, wh),
                        "viewer_window_mismatch",
                    )?;
                } else {
                    accept_widget(&mut found, path, rect, (wx, wy, ww, wh))?;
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
        loop {
            let n = std::io::Read::read(&mut exe, &mut buf)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
        }
        require(
            hex(&hash.finalize()) == r.executable_sha256,
            "viewer_binary_mismatch",
        )?;
        // Scope protocol reporting to a direct, explicitly selected URI. Never
        // expose the URI or infer its backend from the remote window title.
        let args = fs::read(format!("/proc/{}/cmdline", w.pid))?;
        r.validate_launch(&args)?;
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
                    let layout = initial_layout(&bus, w.xid, r.protocol, widget.rect).await?;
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
        if let Some((bus, layout)) = &self.bridge {
            let current: bool = bounded(&self.runtime, async {
                bus.call_method(
                    None::<&str>,
                    "/Viewport",
                    Some(INTERFACE),
                    "Current",
                    &(w.xid, layout.generation, layout.rect),
                )
                .await
                .and_then(|m| m.body().deserialize())
                .map_err(Fault::runtime)
            })?;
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
        self.layout.width == w
            && self.layout.height == h
            && self.layout.generation != 0
            && self.layout.rect.2 > 0
            && self.layout.rect.3 > 0
            && self.layout.rect.0.checked_add(self.layout.rect.2).is_some()
            && self.layout.rect.1.checked_add(self.layout.rect.3).is_some()
            && self
                .target
                .as_ref()
                .is_none_or(|t| t.len() == 48 && t.bytes().all(|b| b.is_ascii_hexdigit()))
    }
}

const INTERFACE: &str = "org.standpoint.Viewport1";
async fn initial_layout(
    bus: &Connection,
    xid: u32,
    protocol: Protocol,
    widget: Rect,
) -> Result<Layout> {
    let (layout, _) = sample(bus, xid).await?;
    require(layout.protocol == protocol, "viewer_protocol_mismatch")?;
    widget_bounds(layout.rect, widget)?;
    Ok(layout)
}

async fn sample(bus: &Connection, xid: u32) -> Result<(Layout, Vec<u8>)> {
    let reply = bus
        .call_method(None::<&str>, "/Viewport", Some(INTERFACE), "Sample", &xid)
        .await
        .map_err(Fault::runtime)?;
    let (generation, protocol, rect, width, height, rgb): (u64, String, Rect, u16, u16, Vec<u8>) =
        reply.body().deserialize().map_err(Fault::runtime)?;
    let protocol = match protocol.as_str() {
        "vnc" => Protocol::Vnc,
        "spice" => Protocol::Spice,
        _ => return Err(Fault::refuse("viewer_protocol_mismatch")),
    };
    require(
        generation > 0 && rgb.len() == crate::frame::extent(width, height)?,
        "invalid_guest_raster",
    )?;
    Ok((
        Layout {
            generation,
            protocol,
            rect,
            width,
            height,
        },
        rgb,
    ))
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
        let start = std::time::Instant::now();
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
        let hash_start = std::time::Instant::now();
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
        let a = &p.decision.action;
        let landing = if let (Some(x), Some(y)) = (a.x, a.y) {
            require(
                (0..i32::from(layout.width)).contains(&x)
                    && (0..i32::from(layout.height)).contains(&y),
                "guest_point_outside",
            )?;
            let (rx, ry, rw, rh) = layout.rect;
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
        let a = &p.decision.action;
        let args = (
            w.xid,
            layout.generation,
            a.kind.as_str(),
            a.x.unwrap_or(0),
            a.y.unwrap_or(0),
            a.keysym
                .as_deref()
                .map_or(0, |s| u32::from(s.as_bytes()[0])),
            layout.rect,
            intent.region,
            intent.prior.as_str(),
        );
        record["before"] = json!({"region":intent.region,"sha256":intent.prior,"generation":layout.generation,"projected_root":intent.landing});
        record["dispatch_begin_mono_ns"] = json!(mono_ns());
        record["dispatch_count"] = Value::Null;
        let ack: bool = bounded(&self.runtime, async {
            bus.call_method(None::<&str>, "/Viewport", Some(INTERFACE), "Gesture", &args)
                .await
                .and_then(|m| m.body().deserialize())
                .map_err(Fault::runtime)
        })?;
        record["dispatch_end_mono_ns"] = json!(mono_ns());
        record["dispatch_count"] = json!(u8::from(ack));
        require(ack, "viewer_gesture_refused")?;
        let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let after = region_digest(&self.raster(w)?, layout.width, intent.region);
            if after != intent.prior {
                record["effect"] = json!({"region":intent.region,"sha256":after,"generation":layout.generation,"verified_mono_ns":mono_ns()});
                return Ok(());
            }
            require(crate::authority::retry_poll(until), "guest_effect_missing")?;
        }
    }
}

pub mod endpoint {
    use super::{Protocol, Registration, bounded, bounded_for, call, connect, x11};
    use crate::{Fault, Result, action::Proposal, hex, ipc, native, provider, require, token};
    use rustix::fs::{self as fd, AtFlags, Mode, OFlags};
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

    fn target(uri: &str) -> Result<(Protocol, String)> {
        let invalid = || Fault::refuse("invalid_endpoint_target");
        require(
            uri.len() <= TARGET_LIMIT && uri.is_ascii(),
            "invalid_endpoint_target",
        )?;
        let (scheme, address) = uri.split_once("://").ok_or_else(invalid)?;
        let protocol = match scheme {
            "vnc" => Protocol::Vnc,
            "spice" => Protocol::Spice,
            _ => return Err(invalid()),
        };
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
                "invalid_endpoint_target",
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

        fn connect(&self) -> Result<UnixStream> {
            let checked = (|| {
                require(self.valid(), "vm_identity_unproved")?;
                ipc::endpoint(&self.console)?;
                let before = fs::symlink_metadata(&self.console)?;
                require(
                    before.file_type().is_socket()
                        && before.uid() == rustix::process::getuid().as_raw()
                        && self.owns_listener()?,
                    "vm_identity_unproved",
                )?;
                let stream = ipc::connect_local(&self.console)?;
                let peer = rustix::net::sockopt::socket_peercred(&stream)?;
                require(
                    u32::try_from(peer.pid.as_raw_pid()).ok() == Some(self.pid)
                        && peer.uid == rustix::process::getuid()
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
                    // This listener is one-use and the upstream is the same connected
                    // socket authenticated before launch. There is no reconnect path.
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
                    && m.uid() == rustix::process::getuid().as_raw()
                    && m.mode() & 0o7777 == 0o700
                    && identity(&m) == identity(&fs::symlink_metadata(&self.path)?),
                "endpoint_directory_changed",
            )?;
            let file = match fd::openat(
                &self.dir,
                FILE,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
                Mode::empty(),
            ) {
                Ok(file) => File::from(file),
                Err(rustix::io::Errno::NOENT) => return Ok(None),
                Err(_) => return Err(Fault::refuse("invalid_endpoint_store")),
            };
            let m = file.metadata()?;
            require(
                m.is_file()
                    && m.uid() == rustix::process::getuid().as_raw()
                    && m.mode() & 0o7777 == 0o600
                    && m.nlink() == 1
                    && m.len() <= LIMIT as u64,
                "invalid_endpoint_store",
            )?;
            let mut bytes = vec![];
            file.take(LIMIT as u64 + 1).read_to_end(&mut bytes)?;
            let corrupt = || Fault::refuse("corrupt_endpoint_store");
            let (sha, records): (String, Records) =
                serde_json::from_slice(&bytes).map_err(|_| corrupt())?;
            let mut handles = HashSet::new();
            let mut keys = HashSet::new();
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
                                r.record.target.is_empty() && guest.valid()
                            } else {
                                target(&r.record.target)
                                    .is_ok_and(|(_, uri)| uri == r.record.target)
                            }
                    })
                    && hex(&Sha256::digest(serde_json::to_vec(&records)?)) == sha,
                "corrupt_endpoint_store",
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
                        && saved.record.guest == guest,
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
            };
            let mut rows = rows.to_vec();
            rows.push(Row {
                key,
                record: record.clone(),
            });
            self.publish(rows)?;
            Ok(record)
        }

        pub(crate) fn list(&self) -> Result<Vec<&Record>> {
            Ok(self
                .rows()?
                .iter()
                .map(|r| &r.record)
                .filter(|r| !r.retired)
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

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ViewerRuntime {
        registration_digest: String,
        library_dirs: Vec<String>,
        data_dirs: Vec<String>,
    }

    impl ViewerRuntime {
        fn read(work: &Path, guest: &PreparedGuest) -> Result<Option<Self>> {
            let invalid = || Fault::refuse("invalid_viewer_runtime");
            let directory = native::open(work)?;
            let file = match fd::openat(
                &directory,
                "viewer-runtime.json",
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
                Mode::empty(),
            ) {
                Ok(file) => File::from(file),
                Err(rustix::io::Errno::NOENT) => return Ok(None),
                Err(_) => return Err(invalid()),
            };
            let meta = file.metadata()?;
            require(
                meta.is_file()
                    && meta.uid() == rustix::process::getuid().as_raw()
                    && meta.mode() & 0o7777 == 0o600
                    && meta.nlink() == 1
                    && meta.len() <= LIMIT as u64,
                "invalid_viewer_runtime",
            )?;
            let mut bytes = vec![];
            file.take(LIMIT as u64 + 1).read_to_end(&mut bytes)?;
            let config: Self = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            require(
                bytes.len() as u64 == meta.len() && config.registration_digest == guest.digest,
                "invalid_viewer_runtime",
            )?;
            Ok(Some(config))
        }

        fn apply(&self, command: &mut Command) -> Result<()> {
            let invalid = || Fault::refuse("invalid_viewer_runtime");
            if !self.library_dirs.is_empty() {
                let libraries = std::env::join_paths(&self.library_dirs).map_err(|_| invalid())?;
                command.env("LD_LIBRARY_PATH", libraries);
            }
            let data = std::env::join_paths(
                self.data_dirs
                    .iter()
                    .map(String::as_str)
                    .chain(["/usr/share"]),
            )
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
            let viewer_runtime = if let Some(guest) = &record.guest {
                ViewerRuntime::read(work, guest)?
            } else {
                None
            };
            let relay = record
                .guest
                .as_ref()
                .map(|guest| {
                    let upstream = guest.connect()?;
                    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
                    Ok::<_, Fault>((listener, upstream))
                })
                .transpose()?;
            let (protocol, uri) = if let Some((listener, _)) = &relay {
                let protocol = record.guest.as_ref().unwrap().protocol;
                let scheme = match protocol {
                    Protocol::Vnc => "vnc",
                    Protocol::Spice => "spice",
                };
                (protocol, format!("{scheme}://{}", listener.local_addr()?))
            } else {
                target(&record.target)?
            };
            let n = x11::display_number(&self.display)?;
            let x = x11::connect(n, &x11::cookie(&self.auth, n)?, None)?;
            let runtime = Builder::new_current_thread().enable_all().build()?;
            let socket = bounded(&runtime, async {
                let bus = connect(&self.session_bus).await?;
                let address: String = call(
                    &bus,
                    "org.a11y.Bus",
                    "/org/a11y/bus",
                    "org.a11y.Bus",
                    "GetAddress",
                    &(),
                )
                .await?;
                let path = address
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
                        format!("unix:path={}", self.session_bus.display()),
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
                if record.guest.is_some() {
                    command
                        .env_remove("LD_LIBRARY_PATH")
                        .env_remove("XDG_DATA_DIRS");
                }
                if let Some(config) = &viewer_runtime {
                    config.apply(&mut command)?;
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
                        let m = match fs::symlink_metadata(&bridge) {
                            Ok(m) => m,
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                return Ok(Probe::Pending);
                            }
                            Err(e) => return Err(e.into()),
                        };
                        require(
                            m.file_type().is_socket()
                                && m.uid() == rustix::process::getuid().as_raw(),
                            "invalid_viewer_bridge",
                        )?;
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
                            for name in owners.into_iter().filter(|name| name.starts_with(':')) {
                                if call::<u32, _>(
                                    &bus,
                                    DB,
                                    DB_PATH,
                                    DB,
                                    "GetConnectionUnixProcessID",
                                    &name,
                                )
                                .await
                                .is_ok_and(|owner| owner == pid)
                                {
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
                        // GTK can map its connecting screen or rebuild a transient node before the guest widget exists.
                        let widget =
                            match bounded_for(&runtime, limit, registration.widget(&bus, &w)) {
                                Ok(widget) => widget,
                                Err(error)
                                    if record.guest.is_some()
                                        && error.code == "viewer_widget_bounds" =>
                                {
                                    stable = None;
                                    return Ok(Probe::Pending);
                                }
                                Err(error) => return Ok(Probe::WidgetFault(error)),
                            };
                        if record.guest.is_some() {
                            // A stopped guest can resize its console during boot. Delay
                            // attachment until consecutive witnesses agree over startup.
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

    fn startup_retryable(code: &str) -> bool {
        matches!(
            code,
            "viewer_widget_missing"
                | "viewer_window_ambiguous"
                | "viewer_window_mismatch"
                | "ax_defunct"
                | "runtime"
        )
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
                Ok(Probe::WidgetFault(e)) if startup_retryable(&e.code) => {}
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
            require(
                meta.is_dir() && meta.uid() == rustix::process::getuid().as_raw(),
                "viewer_directory_changed",
            )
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
                match fs::symlink_metadata(&self.bridge) {
                    Ok(m) => {
                        require(
                            m.file_type().is_socket()
                                && m.uid() == rustix::process::getuid().as_raw(),
                            "invalid_viewer_bridge",
                        )?;
                        fs::remove_file(&self.bridge)?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e.into()),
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

    #[cfg(test)]
    #[test]
    fn prepared_console_refuses_a_reachable_foreign_listener() {
        use std::{io::Read, os::unix::net::UnixListener};

        let directory = std::env::temp_dir().join(format!("sp-v2-{}", token().unwrap()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let console = directory.join("guest console.sock");
        let listener = UnixListener::bind(&console).unwrap();
        let pid = std::process::id();
        let birth = x11::start(pid).unwrap();
        let socket = fs::read_link(format!("/proc/self/fd/{}", listener.as_raw_fd())).unwrap();
        let inode = socket.to_str().unwrap()[8..]
            .trim_end_matches(']')
            .parse()
            .unwrap();
        let guest = PreparedGuest {
            preparation_id: "guest".into(),
            digest: "a".repeat(64),
            console,
            protocol: Protocol::Vnc,
            pid,
            birth,
            inode,
        };
        let mut exact = guest.connect().unwrap();
        let (mut verified, _) = listener.accept().unwrap();
        exact.write_all(b"owned").unwrap();
        let mut bytes = [0; 5];
        verified.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"owned");
        listener.set_nonblocking(true).unwrap();
        let refusals = [(birth + 1, inode), (birth, inode + 1)].map(|(birth, inode)| {
            let foreign = PreparedGuest {
                birth,
                inode,
                ..guest.clone()
            };
            (
                foreign.connect().unwrap_err().code,
                listener.accept().err().map(|error| error.kind()),
            )
        });
        fs::remove_file(guest.console).unwrap();
        fs::remove_dir(directory).unwrap();
        for (code, accept_error) in refusals {
            assert_eq!(code, "vm_identity_unproved");
            assert_eq!(accept_error, Some(std::io::ErrorKind::WouldBlock));
        }
    }
}
