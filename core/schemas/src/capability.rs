// SPDX-License-Identifier: AGPL-3.0-or-later
//! Capability grants — the minimum-surface access declarations apps must provide.
//!
//! Every operation a Kotton app performs must be covered by a declared
//! [`CapabilityGrant`]. Blanket grants are rejected — every grant must
//! reference a specific schema or a specific VFS path.
//!
//! The daemon enforces grants at every IPC call. The v0.6 WASM sandbox
//! enforces them at the process boundary — a WASM app literally cannot issue
//! an IPC request it was not granted, regardless of what it tries.
//!
//! ## Examples
//!
//! ```
//! # use kotton_schemas::capability::{CapabilityGrant, CapabilityKind};
//! # use kotton_schemas::SchemaId;
//! # use kotton_common::namespace::{NSID_CONTACTS, NSID_NOTES};
//! // A notes app that reads and writes notes, and reads contacts:
//! let grants = vec![
//!     CapabilityGrant::schema(CapabilityKind::Read,  SchemaId::from_static(NSID_NOTES)),
//!     CapabilityGrant::schema(CapabilityKind::Write, SchemaId::from_static(NSID_NOTES)),
//!     CapabilityGrant::schema(CapabilityKind::Read,  SchemaId::from_static(NSID_CONTACTS)),
//! ];
//! ```

use crate::SchemaId;
use serde::{Deserialize, Serialize};

/// The access direction a capability grant covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-types", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts-types", ts(export))]
#[serde(rename_all = "snake_case")]
pub enum CapabilityKind {
    /// Read records / read VFS files.
    Read,
    /// Create, update, or delete records / write VFS files.
    Write,
    /// Invoke an action capability that is neither a read nor a write of a named
    /// resource — using a media device, initiating/receiving a call, launching an
    /// app, etc. (H1 — see `ideas/CAPABILITY-UNIFICATION-MEDIA-CALL.md`).
    Use,
}

/// A media device an app may be granted the use of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-types", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts-types", ts(export))]
#[serde(rename_all = "snake_case")]
pub enum MediaDevice {
    Microphone,
    Camera,
    Screen,
}

/// The direction of a call capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-types", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts-types", ts(export))]
#[serde(rename_all = "snake_case")]
pub enum CallDirection {
    Initiate,
    Receive,
}

/// The direction of a messaging capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-types", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts-types", ts(export))]
#[serde(rename_all = "snake_case")]
pub enum MessageDirection {
    Send,
    Receive,
}

/// The resource or action a capability grant applies to.
///
/// `Schema`/`Vfs` are read/write resources; the remaining variants are **action**
/// capabilities (kind [`CapabilityKind::Use`]) that unify media/call/apps/etc.
/// onto the same signed, revocable grant path as schema/VFS
/// (H1 — see `ideas/CAPABILITY-UNIFICATION-MEDIA-CALL.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-types", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts-types", ts(export))]
#[serde(tag = "resource", rename_all = "snake_case")]
pub enum CapabilityTarget {
    /// A named schema — `schema.read:<publisher>/<name>`. The field keeps the name it had
    /// on the wire when a schema's identity was a reverse-domain string; it carries a
    /// [`SchemaId`].
    Schema { nsid: SchemaId },
    /// A path in one of the person's drives, or in all of them — `vfs.read:first:/notes`,
    /// `vfs.read:*:/notes`. There is no file grant without a drive, so one written before a
    /// grant named its drive does not decode ([`words_for_unread_grant`]).
    Vfs { drive: GrantDrive, path: String },
    /// A media device — `media.microphone` / `media.camera` / `media.screen`.
    Media { device: MediaDevice },
    /// A call capability — `call.initiate` / `call.receive`.
    Call { direction: CallDirection },
    /// A messaging capability — `messages.send` / `messages.receive`.
    Messages { direction: MessageDirection },
    /// Subscribe to the event bus — `events.subscribe`.
    Events,
    /// Outbound network fetch — `network.fetch`.
    Network,
    /// Ask a model that runs on this machine — `infer.run` (RFC-0085).
    ///
    /// **Exclusive with every outbound interface**, which is enforced where the
    /// interfaces are handed out rather than here: granted alongside `Call` or
    /// `Messages`, it makes the component fail to instantiate, because
    /// `DeclaredInterfaces::add_to_linker` refuses to build a linker holding
    /// both. `Network` is not in that list and needs no refusal — it lights no
    /// interface in `world app` at all; `external-net` belongs to `world
    /// fetcher`, whose linker this one cannot be. RFC-0085 IN8 is what the
    /// exclusion buys: a hostile instruction in an imported passage reaches at
    /// worst a wrong answer, because there is nothing in the same component to
    /// carry it out.
    ///
    /// Not scoped by model. Which models exist is the person's installation, not
    /// the app's declaration, and a grant naming one would be a durable
    /// identifier two apps could join on for no benefit.
    Infer,
    /// Launch another installed app as a separate confined guest — `apps.launch`.
    AppLaunch,
    /// Render custom UI surfaces — `ui.custom`.
    Ui,
    /// An extension's own quarantine namespace — `quarantine:<extension-id>`.
    ///
    /// **Kept for the grant format alone.** A [`CapabilityTarget`] is inside a signed
    /// `GrantEnvelope`, so a grant that names this target must still decode, verify and be
    /// shown for what it is. Nothing here mints one, no request asks for one, and there is
    /// no manifest key for it: `AppManifest::from_toml` rejects unknown capability keys.
    ///
    /// Its own target rather than a [`CapabilityTarget::Vfs`] grant: holding it reaches
    /// nothing else in the store, and one extension's covers no other's.
    Quarantine { extension_id: String },
    /// Authority to admit a member to one root — `org.invite:<root>`, kind
    /// [`CapabilityKind::Use`] (RFC-0088 rule 5).
    ///
    /// **Held by a person, never by an app.** A root an org owns is the org's to let people
    /// into, and the org delegates that by issuing this in a grant envelope to a member;
    /// whoever holds it may admit someone. It is a capability and not a role: the code asks
    /// whether an envelope from the root's owner carries this target, and a *name* for a
    /// bundle that includes it — "maintainer", say — lives in the project's records and
    /// nowhere in the code (DEC-0038, DEC-0080). There is deliberately **no manifest key** for
    /// it, so an app cannot ask for it and `AppManifest::from_toml` refuses the attempt.
    ///
    /// `root` is the root's id as its members' sets hold it.
    ///
    /// **Kept for the grant format alone**: a signed envelope that names it must still decode,
    /// verify and be shown for what it is. Nothing here issues one or acts on one.
    OrgInvite { root: String },
    /// Membership of one root — `root.member:<root>`, kind [`CapabilityKind::Read`] — the
    /// grant that says an identity is in the root (R12: membership is who may read).
    ///
    /// Issued by the root's owner, or by a holder of [`CapabilityTarget::OrgInvite`] on the
    /// same root with the owner's envelope beside it. Like `OrgInvite`, it has no manifest
    /// key: membership is a person's, and a grant to software is not membership (Article IV).
    ///
    /// **Kept for the grant format alone**, as `OrgInvite` is: nothing here issues one.
    RootMember { root: String },
}

/// The id of the person's first drive, whose files are the tree in `data`. The same word for
/// everyone, so it joins nothing; every other drive's id is random.
pub const FIRST_DRIVE_ID: &str = "first";

/// Which of the person's drives a file grant covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-types", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts-types", ts(export))]
#[serde(rename_all = "snake_case")]
pub enum GrantDrive {
    /// The one drive of this id.
    One(String),
    /// Every drive the person has on this device, those made after the grant among them.
    All,
}

impl GrantDrive {
    /// How [`CapabilityGrant::display_string`] and a binding spell every drive.
    const ALL: &'static str = "*";

    /// The person's first drive, whose files are the tree in `data`.
    pub fn first() -> Self {
        Self::One(FIRST_DRIVE_ID.to_owned())
    }

    /// Whether a grant of this covers `asked`. One drive covers itself; all cover any.
    pub fn covers(&self, asked: &Self) -> bool {
        matches!(self, Self::All) || self == asked
    }

    /// `path` in this drive, spelled `<drive>:<path>` with the drive's id, or `*` for all.
    pub fn spelled(&self, path: &str) -> String {
        match self {
            Self::One(id) => format!("{id}:{path}"),
            Self::All => format!("{}:{path}", Self::ALL),
        }
    }

    /// The drive and the path [`Self::spelled`] wrote. A drive's id holds no `:`.
    pub fn read_spelled(spelled: &str) -> Option<(Self, &str)> {
        let (drive, path) = spelled.split_once(':')?;
        match drive {
            "" => None,
            Self::ALL => Some((Self::All, path)),
            id => Some((Self::One(id.to_owned()), path)),
        }
    }
}

/// One of the person's drives, as the person knows it and as a grant names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-types", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts-types", ts(export))]
pub struct NamedDrive {
    /// What a grant names it by ([`GrantDrive::One`]).
    pub id: String,
    /// The person's name for it.
    pub name: String,
}

/// Every drive of the person's, as a permission says it.
pub const ALL_MY_DRIVES: &str = "All my drives";

/// `name` as a drive may be called by it: no space around it, and each run of white space in it
/// one space. A name is said beside a permission and written before a path, so it is none of the
/// words that say every drive, `<name>:/<path>` reads one way, and names that render alike are
/// one name: a character that is not seen, or that changes how the rest reads, is in none.
///
/// # Errors
///
/// In words for the person.
pub fn drive_name(name: &str) -> Result<String, String> {
    let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
    if name.is_empty() {
        return Err("a drive needs a name".to_owned());
    }
    if name == GrantDrive::ALL || name.eq_ignore_ascii_case(ALL_MY_DRIVES) {
        return Err(format!("'{name}' says every drive of yours, so no drive is called it"));
    }
    let unseen = |c| crate::petname::is_hostile_char(c) || crate::petname::renders_blank(c);
    if name.contains(":/") || name.chars().any(unseen) {
        // Escaped whole where it is refused for a character that is not seen: `{:?}` leaves some.
        let shown: String = name.chars().map(|c| if unseen(c) { c.escape_unicode().to_string() } else { c.to_string() }).collect();
        return Err(format!("'{shown}' is not a drive's name: it holds ':/' or a character that is not seen"));
    }
    Ok(name)
}

/// Read `<drive>:/<path>` as a person writes it, the drive by its name among `drives`, or `*`
/// for all of them. The longest name that fits is taken, since a name may hold a `:`. A name
/// that two of them share names neither.
///
/// # Errors
///
/// In words for the person, where it names no drive or none of theirs.
pub fn drive_and_path(written: &str, drives: &[NamedDrive]) -> Result<(GrantDrive, String), String> {
    let after = |name: &str| {
        written.strip_prefix(name)?.strip_prefix(':').filter(|path| path.starts_with('/')).map(str::to_owned)
    };
    if let Some(path) = after(GrantDrive::ALL) {
        return Ok((GrantDrive::All, path));
    }
    let (drive, path) = drives
        .iter()
        .filter_map(|drive| Some((drive, after(&drive.name)?)))
        .max_by_key(|(drive, _)| drive.name.len())
        .ok_or_else(|| {
            let names: Vec<_> = drives.iter().map(|drive| format!("'{}'", drive.name)).collect();
            format!("a place for files is written <drive>:/<path>, and the drive is one of yours: {}", names.join(", "))
        })?;
    if drives.iter().filter(|other| other.name == drive.name).count() > 1 {
        return Err(format!("two of your drives are called '{}'; rename one, then name the one you mean", drive.name));
    }
    Ok((GrantDrive::One(drive.id.clone()), path))
}

/// What a person is told of a stored or imported grant that `e` says does not decode: in plain
/// words where it names no drive, as one an earlier version wrote.
pub fn words_for_unread_grant(e: &serde_json::Error) -> String {
    if e.to_string().contains("missing field `drive`") {
        return "this permission to files was given in an earlier version and does not say which drive, \
                so it is not used; give it again"
            .to_owned();
    }
    format!("a permission does not read: {e}")
}

/// A single capability declaration. Apps must list all grants they require.
///
/// At install time the daemon presents the list to the user for approval.
/// After approval the daemon enforces every grant at the IPC boundary.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-types", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts-types", ts(export))]
pub struct CapabilityGrant {
    pub kind: CapabilityKind,
    pub target: CapabilityTarget,
}

impl CapabilityGrant {
    /// Construct a schema-scoped capability grant.
    pub fn schema(kind: CapabilityKind, nsid: SchemaId) -> Self {
        Self {
            kind,
            target: CapabilityTarget::Schema { nsid },
        }
    }

    /// Construct a grant to a path in one drive, or in all of them.
    pub fn vfs(kind: CapabilityKind, drive: GrantDrive, path: impl Into<String>) -> Self {
        Self {
            kind,
            target: CapabilityTarget::Vfs { drive, path: path.into() },
        }
    }

    /// Construct a `Use`-kind action grant for the given target. Used for the
    /// media/call/messages/events/network/apps.launch/ui capabilities (H1).
    pub fn action(target: CapabilityTarget) -> Self {
        Self {
            kind: CapabilityKind::Use,
            target,
        }
    }

    /// Use of a media device (`media.microphone` / `media.camera` / `media.screen`).
    pub fn media(device: MediaDevice) -> Self {
        Self::action(CapabilityTarget::Media { device })
    }

    /// A call capability (`call.initiate` / `call.receive`).
    pub fn call(direction: CallDirection) -> Self {
        Self::action(CapabilityTarget::Call { direction })
    }

    /// A messaging capability (`messages.send` / `messages.receive`).
    pub fn messages(direction: MessageDirection) -> Self {
        Self::action(CapabilityTarget::Messages { direction })
    }

    /// Authority to admit a member to `root` (`org.invite:<root>`), which a root's owner
    /// delegates to a person (RFC-0088 rule 5).
    pub fn org_invite(root: impl Into<String>) -> Self {
        Self::action(CapabilityTarget::OrgInvite { root: root.into() })
    }

    /// Membership of `root` (`root.member:<root>`) — read, because membership is who may
    /// read a root (RFC-0071 R12).
    pub fn root_member(root: impl Into<String>) -> Self {
        Self {
            kind: CapabilityKind::Read,
            target: CapabilityTarget::RootMember { root: root.into() },
        }
    }

    /// Render this grant as its canonical display / storage string, matching the
    /// manifest capability keys: `schema.read:<publisher>/<name>`, `vfs.write:<drive id>:/path`, or an
    /// action key like `media.camera` / `call.initiate` / `apps.launch`. Single
    /// source of truth so a new `CapabilityTarget` variant is rendered in one
    /// place, not re-matched across the shell / CLI / daemon (H1).
    pub fn display_string(&self) -> String {
        let rw = match self.kind {
            CapabilityKind::Read => "read",
            CapabilityKind::Write => "write",
            CapabilityKind::Use => "use",
        };
        match &self.target {
            CapabilityTarget::Schema { nsid } => format!("schema.{rw}:{nsid}"),
            CapabilityTarget::Vfs { drive, path } => format!("vfs.{rw}:{}", drive.spelled(path)),
            CapabilityTarget::Media { device } => match device {
                MediaDevice::Microphone => "media.microphone",
                MediaDevice::Camera => "media.camera",
                MediaDevice::Screen => "media.screen",
            }
            .to_string(),
            CapabilityTarget::Call { direction } => match direction {
                CallDirection::Initiate => "call.initiate",
                CallDirection::Receive => "call.receive",
            }
            .to_string(),
            CapabilityTarget::Messages { direction } => match direction {
                MessageDirection::Send => "messages.send",
                MessageDirection::Receive => "messages.receive",
            }
            .to_string(),
            CapabilityTarget::Events => "events.subscribe".to_string(),
            CapabilityTarget::Network => "network.fetch".to_string(),
            CapabilityTarget::Infer => "infer.run".to_string(),
            CapabilityTarget::AppLaunch => "apps.launch".to_string(),
            CapabilityTarget::Ui => "ui.custom".to_string(),
            CapabilityTarget::Quarantine { extension_id } => {
                format!("quarantine.{rw}:{extension_id}")
            }
            CapabilityTarget::OrgInvite { root } => format!("org.invite:{root}"),
            CapabilityTarget::RootMember { root } => format!("root.member:{root}"),
        }
    }

    /// [`Self::display_string`], with a drive said by its name among `drives` and by no id: what
    /// a list of apps says, which is answered beyond this device.
    pub fn named_string(&self, drives: &[NamedDrive]) -> String {
        let CapabilityTarget::Vfs { drive, path } = &self.target else {
            return self.display_string();
        };
        let rw = if self.kind == CapabilityKind::Write { "write" } else { "read" };
        let name = match drive {
            GrantDrive::All => ALL_MY_DRIVES,
            GrantDrive::One(id) => drives.iter().find(|d| d.id == *id).map_or("a drive with no name here", |d| &d.name),
        };
        format!("vfs.{rw}:{name}:{path}")
    }

    /// The grant [`Self::display_string`] renders as `shown`, or `None` when it renders none:
    /// its inverse, so a caller handed the display strings (an install's answer) can say each
    /// grant as it says a requested one. A key it does not know is `None`, never a guess.
    pub fn from_display_string(shown: &str) -> Option<Self> {
        let kind_of = |rw: &str| match rw {
            "read" => Some(CapabilityKind::Read),
            "write" => Some(CapabilityKind::Write),
            "use" => Some(CapabilityKind::Use),
            _ => None,
        };
        if let Some((key, rest)) = shown.split_once(':') {
            let kinded = |prefix: &str| key.strip_prefix(prefix).and_then(kind_of);
            if let Some(kind) = kinded("schema.") {
                return SchemaId::parse(rest).ok().map(|nsid| Self::schema(kind, nsid));
            }
            if let Some(kind) = kinded("vfs.") {
                let (drive, path) = GrantDrive::read_spelled(rest)?;
                return Some(Self::vfs(kind, drive, path));
            }
            if let Some(kind) = kinded("quarantine.") {
                return Some(Self { kind, target: CapabilityTarget::Quarantine { extension_id: rest.to_owned() } });
            }
            return match key {
                "org.invite" => Some(Self::org_invite(rest)),
                "root.member" => Some(Self::root_member(rest)),
                _ => None,
            };
        }
        let target = match shown {
            "media.microphone" => CapabilityTarget::Media { device: MediaDevice::Microphone },
            "media.camera" => CapabilityTarget::Media { device: MediaDevice::Camera },
            "media.screen" => CapabilityTarget::Media { device: MediaDevice::Screen },
            "call.initiate" => CapabilityTarget::Call { direction: CallDirection::Initiate },
            "call.receive" => CapabilityTarget::Call { direction: CallDirection::Receive },
            "messages.send" => CapabilityTarget::Messages { direction: MessageDirection::Send },
            "messages.receive" => CapabilityTarget::Messages { direction: MessageDirection::Receive },
            "events.subscribe" => CapabilityTarget::Events,
            "network.fetch" => CapabilityTarget::Network,
            "infer.run" => CapabilityTarget::Infer,
            "apps.launch" => CapabilityTarget::AppLaunch,
            "ui.custom" => CapabilityTarget::Ui,
            _ => return None,
        };
        Some(Self::action(target))
    }
}

/// A set of [`CapabilityGrant`]s declared by an app.
///
/// Used by the sandbox and the daemon to check whether a particular operation
/// is permitted before executing it.
///
/// # Examples
///
/// ```
/// # use kotton_schemas::capability::{CapabilityGrant, CapabilityKind, CapabilityTarget, CapabilitySet};
/// # use kotton_schemas::SchemaId;
/// # use kotton_common::namespace::NSID_NOTES;
/// let grants = vec![
///     CapabilityGrant::schema(CapabilityKind::Read, SchemaId::from_static(NSID_NOTES)),
/// ];
/// let set = CapabilitySet::new(grants);
/// assert!(set.allows(&CapabilityKind::Read, &CapabilityTarget::Schema {
///     nsid: SchemaId::from_static(NSID_NOTES),
/// }));
/// assert!(!set.allows(&CapabilityKind::Write, &CapabilityTarget::Schema {
///     nsid: SchemaId::from_static(NSID_NOTES),
/// }));
/// ```
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CapabilitySet(Vec<CapabilityGrant>);

/// Who approved an install's capabilities, and therefore whose decision the
/// user's signing key is about to attest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConsentSource {
    /// A human was shown these grants and said yes, through a client holding
    /// their session. The only source that may mint authority for an app the
    /// user chose to install.
    User,
    /// Installed by the daemon itself, with nobody at the keyboard. No install
    /// is made this way; a record that says so is read as what it says, and
    /// never as a user's decision.
    SystemBundled,
}

/// Capabilities a caller has **explicitly approved** for an install.
///
/// Before this type existed, `app_install` read `manifest.capabilities` and
/// signed them with the user's identity key, 365-day validity, no approval step
/// ([`IDEA-install-consent-gate`], security-audit finding H2). The signature
/// attested "the user's key signed these bytes" and was produced automatically
/// for whatever the app asked for — including, after H1, `media.camera`.
///
/// **There is deliberately no `From<AppManifest>` and no `Default`.** The defect
/// was not a missing check; it was that "what the app declared" could reach a
/// signature without anyone having said yes, and a check would have been one
/// more thing to remember. A value of this type is a claim that something
/// outside the install function approved these grants, and [`ConsentSource`]
/// names which something. Constructing one is the distinct step the audit asked
/// for — you cannot write the auto-mint back by accident, only on purpose and
/// under a name that says what you did.
///
/// [`IDEA-install-consent-gate`]: https://kotton.sh/records/IDEA-install-consent-gate
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovedCapabilities {
    grants: Vec<CapabilityGrant>,
    source: ConsentSource,
    /// The bindings the file grants were built from ([`Self::from_bindings`]), `(shape id,
    /// path)` with the path's drive by its id ([`GrantDrive::spelled`]): the record of which paths the person chose. A client
    /// may send every shape's effective target, the app's default included for a shape the
    /// person left where it was (the shell does), so a binding in it is not by itself one the
    /// person typed; one whose path differs from its shape's default is. `None` when nothing
    /// records it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bindings: Option<Vec<(String, String)>>,
}

impl ApprovedCapabilities {
    /// A human approved exactly these grants, through a client holding their session.
    ///
    /// The daemon cannot cryptographically verify that a human was present — that
    /// is the structural limit `IDEA-install-consent-gate` names, and it is why
    /// the guarantee here is "the daemon signs only a set a caller named", not
    /// "consent is proven". What this removes is the path where nobody named one.
    pub fn approved_by_user(grants: Vec<CapabilityGrant>) -> Self {
        Self { grants, source: ConsentSource::User, bindings: None }
    }

    /// The approved grants.
    pub fn grants(&self) -> &[CapabilityGrant] {
        &self.grants
    }

    /// Who approved them.
    pub fn source(&self) -> ConsentSource {
        self.source
    }

    /// The bindings the file grants were built from, each drive by its id, every shape's effective target
    /// among them when the client sent those; `None` when nothing records which paths the
    /// person chose.
    pub fn bindings(&self) -> Option<&[(String, String)]> {
        self.bindings.as_deref()
    }

    /// Build the approved set from **bindings**, not from grants a caller sent.
    ///
    /// This is the constructor RFC-0021's ceremony needs, and it exists instead
    /// of loosening [`Self::is_subset_of`]. The subset rule refuses anything the
    /// manifest did not request, which is what stops a client widening a grant —
    /// and it also refuses a user's rebinding of `/notes` to `/journal`, because
    /// that is not a grant the manifest requested either
    /// ([`TASK-the-subset-rule-forbids-the-binding`]).
    ///
    /// Loosening the rule for VFS targets would have let a client move a grant to
    /// `/` and call it a rebinding. So the client does not send a grant at all:
    /// it sends `(shape id, chosen path)`, and this builds the grant from the
    /// **host's own reading of the manifest**, substituting only the target. A
    /// capability the manifest never declared cannot be produced here — not
    /// because it is checked for, but because there is no shape to name.
    ///
    /// Each chosen path is in a drive: `bindings` are `(shape id, <drive>:/<path>)`, the drive
    /// by its name among `drives`, the person's. A shape left out is refused, whatever the
    /// manifest asked, since nobody chose its drive; and only a shape that asked for every
    /// drive is bound to every drive.
    ///
    /// An unknown shape id is an error rather than a skip: a client naming a
    /// shape that does not exist has misread the manifest, and silently
    /// installing with fewer grants than the user was shown is the wrong
    /// recovery.
    ///
    /// [`TASK-the-subset-rule-forbids-the-binding`]: https://kotton.sh/records/TASK-the-subset-rule-forbids-the-binding
    pub fn from_bindings(
        shapes: &[crate::CapabilityShape],
        bindings: &[(String, String)],
        drives: &[NamedDrive],
        also_approved: Vec<CapabilityGrant>,
    ) -> Result<Self, String> {
        for (id, _) in bindings {
            if !shapes.iter().any(|s| &s.id == id) {
                return Err(format!(
                    "no capability shape '{id}' in this app's manifest — \
                     the daemon binds only what the app declared"
                ));
            }
        }

        let mut grants = Vec::new();
        let mut chosen = Vec::new();
        for shape in shapes {
            let Some((_, written)) = bindings.iter().find(|(id, _)| id == &shape.id) else {
                return Err(format!("no drive was chosen for '{}'", shape.id));
            };
            let (drive, path) = drive_and_path(written, drives)?;
            if drive == GrantDrive::All && !shape.all_drives {
                return Err(format!("this app asks for one drive for '{}', and is not given them all", shape.id));
            }
            chosen.push((shape.id.clone(), drive.spelled(&path)));
            // One shape, one target, one grant per kind it carries. Binding
            // moves the resource; it never changes what may be done there.
            for kind in &shape.access {
                grants.push(CapabilityGrant::vfs(kind.clone(), drive.clone(), path.clone()));
            }
        }
        grants.extend(also_approved);

        Ok(Self {
            grants,
            source: ConsentSource::User,
            bindings: Some(chosen),
        })
    }

    /// Whether this approval is admissible for an app declaring `requested`
    /// and `shapes`.
    ///
    /// The rule [`Self::is_subset_of`] enforces — every approved grant must be
    /// one the manifest asked for — is right for everything except the resource
    /// a user is invited to *move*. A rebinding of `/notes` to `/journal` is not
    /// a grant the manifest requested, and refusing it refuses RFC-0021's
    /// ceremony ([`TASK-the-subset-rule-forbids-the-binding`]).
    ///
    /// So VFS grants are judged against the **shapes** rather than the targets:
    /// admissible if the manifest declared a shape of that kind, and a grant to
    /// every drive only for a shape that asked for every drive. Everything else
    /// is judged exactly as before.
    ///
    /// **What this gives up, stated plainly.** Where the daemon could previously
    /// say "this app holds exactly the paths its manifest named", it can now say
    /// only "this app holds as many VFS resources as its manifest declared, of
    /// the kinds it declared". Binding moves *which path* from the manifest to
    /// the caller — that is what binding is — and the daemon cannot verify a
    /// human chose it, only that the shape set was not grown. That bound is the
    /// one worth keeping and it is kept: an app declaring one read shape cannot
    /// come out of install holding two, or holding a write.
    ///
    /// Evaluated from the manifest at the point of use rather than trusted from
    /// how the value was constructed, so a value built by any route gets the
    /// same answer.
    ///
    /// [`TASK-the-subset-rule-forbids-the-binding`]: https://kotton.sh/records/TASK-the-subset-rule-forbids-the-binding
    pub fn is_admissible_for(
        &self,
        requested: &[CapabilityGrant],
        shapes: &[crate::CapabilityShape],
    ) -> bool {
        let asked: Vec<String> = requested.iter().map(|g| g.display_string()).collect();
        let (mut vfs_seen, mut all_seen) = (0usize, 0usize);
        for grant in &self.grants {
            match &grant.target {
                CapabilityTarget::Vfs { drive, .. } => {
                    let all = *drive == GrantDrive::All;
                    if !shapes.iter().any(|s| s.access.contains(&grant.kind) && (s.all_drives || !all)) {
                        return false;
                    }
                    vfs_seen += 1;
                    all_seen += usize::from(all);
                }
                _ => {
                    if !asked.contains(&grant.display_string()) {
                        return false;
                    }
                }
            }
        }
        // The count is half the bound. Without it an app declaring one read
        // shape could be approved for ten, each individually "of a declared
        // kind" — widening by repetition rather than by naming something new.
        //
        // Counted over *kinds*, not shapes, since 2026-09-03: one shape with
        // `access = ["read", "write"]` legitimately yields two grants.
        let allowed: usize = shapes.iter().map(|s| s.access.len()).sum();
        let of_all: usize = shapes.iter().filter(|s| s.all_drives).map(|s| s.access.len()).sum();
        vfs_seen <= allowed && all_seen <= of_all
    }

    /// Whether every approved grant was actually requested by `requested`.
    ///
    /// The daemon will not sign a capability the app never asked for, so a
    /// client cannot use the approval channel to *widen* a grant — only to
    /// narrow or accept what the manifest declared. Compared by
    /// [`CapabilityGrant::display_string`], which is the same rendering the user
    /// was shown.
    pub fn is_subset_of(&self, requested: &[CapabilityGrant]) -> bool {
        let asked: Vec<String> = requested.iter().map(|g| g.display_string()).collect();
        self.grants
            .iter()
            .all(|g| asked.contains(&g.display_string()))
    }
}

impl CapabilitySet {
    /// Create a new set from a list of grants.
    /// The grants in this set.
    ///
    /// Added 2026-08-24 so the host can build a component linker from what an app
    /// *declared* rather than handing every app every interface. `allows` answers
    /// "may it do this", which is the wrong question at link time — there the
    /// question is "does it get to ask at all" (RFC-0068).
    pub fn grants_slice(&self) -> &[CapabilityGrant] {
        &self.0
    }

    pub fn new(grants: Vec<CapabilityGrant>) -> Self {
        Self(grants)
    }

    /// Returns `true` if the set contains a grant that covers `kind` on `target`.
    ///
    /// A file grant's drive is matched before its path: one drive covers itself, and all cover
    /// any ([`GrantDrive::covers`]). The path matches prefix-style: a grant for `/notes` covers `/notes/todo.md`.
    /// A root grant (`/`) covers the whole of the drive — the broad, user-approved breadth a
    /// shell or backup tool requests (RFC-0021/RFC-0028).
    ///
    /// Both the grant prefix and the requested path are normalized before comparison
    /// so that `..` traversal sequences cannot bypass the prefix check.
    pub fn allows(&self, kind: &CapabilityKind, target: &CapabilityTarget) -> bool {
        self.0.iter().any(|g| {
            if &g.kind != kind {
                return false;
            }
            match (&g.target, target) {
                (CapabilityTarget::Schema { nsid: a }, CapabilityTarget::Schema { nsid: b }) => {
                    a == b
                }
                (
                    CapabilityTarget::Vfs { drive: held, path: prefix },
                    CapabilityTarget::Vfs { drive: asked, path: req },
                ) => {
                    if !held.covers(asked) {
                        return false;
                    }
                    let norm_prefix = normalize_vfs_path(prefix);
                    let norm_req = normalize_vfs_path(req);
                    // A root grant covers everything (every normalized path is under `/`).
                    // Otherwise require an exact match or a descendant of `prefix/` — the
                    // trailing slash stops `/notes` from covering a sibling like
                    // `/notesother`. (Without the root special-case, `format!("{}/", "/")`
                    // is `"//"` and a `/` grant would cover only `/` itself.)
                    norm_prefix == "/"
                        || norm_req == norm_prefix
                        || norm_req.starts_with(&format!("{}/", norm_prefix))
                }
                // Action capabilities (H1) match by exact target equality — there
                // is no prefix/scope semantics for using the camera or launching an
                // app. `kind` already matched above (Use == Use).
                (CapabilityTarget::Media { device: a }, CapabilityTarget::Media { device: b }) => {
                    a == b
                }
                (CapabilityTarget::Call { direction: a }, CapabilityTarget::Call { direction: b }) => {
                    a == b
                }
                (
                    CapabilityTarget::Messages { direction: a },
                    CapabilityTarget::Messages { direction: b },
                ) => a == b,
                (CapabilityTarget::Events, CapabilityTarget::Events)
                | (CapabilityTarget::Network, CapabilityTarget::Network)
                | (CapabilityTarget::Infer, CapabilityTarget::Infer)
                | (CapabilityTarget::AppLaunch, CapabilityTarget::AppLaunch)
                | (CapabilityTarget::Ui, CapabilityTarget::Ui) => true,
                // A quarantine grant covers exactly one extension's own
                // namespace — never another's, and never with prefix breadth.
                (
                    CapabilityTarget::Quarantine { extension_id: a },
                    CapabilityTarget::Quarantine { extension_id: b },
                ) => a == b,
                // Authority over one root covers that root and no other — never a prefix,
                // never "every root the org owns".
                (CapabilityTarget::OrgInvite { root: a }, CapabilityTarget::OrgInvite { root: b })
                | (CapabilityTarget::RootMember { root: a }, CapabilityTarget::RootMember { root: b }) => {
                    a == b
                }
                _ => false,
            }
        })
    }

    /// Iterate over all grants in the set.
    pub fn iter(&self) -> impl Iterator<Item = &CapabilityGrant> {
        self.0.iter()
    }

    /// Number of grants in the set.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the set contains no grants.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
/// Moved here from `core/fs` 2026-08-21. Its own doc already said why it must be
/// shared — *"the sealed replication verbs address the same key space and must
/// agree with it exactly"* — and holding it in `fs` made `sync` depend on `fs`
/// to get that agreement. Beside `normalize_vfs_path`, which it wraps, both see
/// one copy and neither owns it.
///
/// Map a caller's path onto a storage key.
///
/// Normalises separators, collapses `.` and `..` so a traversal cannot resolve
/// to a sibling key, and strips the leading slash. The capability check already
/// rejects traversal (audit H3); this must not honour it either, which is
/// defence in depth rather than duplication.
///
/// Public because the VFS views above this crate (`kotton_store::fs_view`, the
/// app daemon) address the same key space and must agree with it exactly — a
/// second implementation is how the two would quietly diverge. The sealed
/// replication verbs do not use it: a key a peer names is refused when it is
/// not canonical, never rewritten into one that is
/// (`kotton_sys::store::StorageKey`, kotton #275).
pub fn to_object_key(path: &str) -> String {
    let unix = path.replace('\\', "/");
    normalize_vfs_path(&unix)
        .trim_start_matches('/')
        .to_string()
}

/// Whether `name` is one name in a folder, as the store reads it: not empty, no
/// separator in it, and not `.` or `..`.
pub fn is_one_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && to_object_key(name) == name
}

/// The folder of a person's tree where `keep` records what each of their devices keeps. The
/// record is Kotton's, and no app is shown it or reaches it.
pub const KEPT_DIR: &str = "/.kept";

/// Whether `path` is [`KEPT_DIR`], or is beneath it.
pub fn is_the_record_of_what_is_kept(path: &str) -> bool {
    to_object_key(path).split('/').next() == Some(to_object_key(KEPT_DIR).as_str())
}

/// Normalize a VFS path string by resolving `.` and `..` components.
///
/// The result always starts with `/` and never escapes the root. For example:
/// - `/notes/../secrets` → `/secrets`
/// - `/notes/../../etc/passwd` → `/etc/passwd` (traversal visible; grant check will reject it)
/// - `/../../../etc` → `/etc`
///
/// This function does **not** enforce access boundaries — it only canonicalizes the
/// string so that `CapabilitySet::allows` can do a reliable prefix comparison.
/// The escape guard lives in the sandbox layer.
pub fn normalize_vfs_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let grant = CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes");
        let json = serde_json::to_string(&grant).unwrap();
        let back: CapabilityGrant = serde_json::from_str(&json).unwrap();
        assert_eq!(back.kind, CapabilityKind::Read);
        match back.target {
            CapabilityTarget::Vfs { path, .. } => assert_eq!(path, "/notes"),
            _ => panic!("expected Vfs target"),
        }
    }

    #[test]
    fn normalize_vfs_path_basic() {
        assert_eq!(normalize_vfs_path("/notes"), "/notes");
        assert_eq!(normalize_vfs_path("/notes/todo.md"), "/notes/todo.md");
        assert_eq!(normalize_vfs_path("/"), "/");
        assert_eq!(normalize_vfs_path(""), "/");
    }

    #[test]
    fn normalize_vfs_path_traversal() {
        assert_eq!(normalize_vfs_path("/notes/../secrets"), "/secrets");
        assert_eq!(normalize_vfs_path("/notes/../../etc/passwd"), "/etc/passwd");
        assert_eq!(normalize_vfs_path("/../../../etc"), "/etc");
        assert_eq!(normalize_vfs_path("/a/b/c/../../d"), "/a/d");
    }

    #[test]
    fn normalize_vfs_path_dots() {
        assert_eq!(normalize_vfs_path("/notes/./todo.md"), "/notes/todo.md");
        assert_eq!(normalize_vfs_path("/./notes"), "/notes");
    }

    /// **Inviting is a capability on one root, checked as a capability** (RFC-0088 rule 5,
    /// DEC-0080). An invite on one root is not an invite on another, it is not membership,
    /// and membership is not an invite — each is asked for by its own target and kind.
    #[test]
    fn inviting_and_membership_are_capabilities_on_one_root() {
        let held = CapabilitySet::new(vec![CapabilityGrant::org_invite("r1")]);
        let invite = |r: &str| CapabilityTarget::OrgInvite { root: r.into() };
        let member = |r: &str| CapabilityTarget::RootMember { root: r.into() };
        assert!(held.allows(&CapabilityKind::Use, &invite("r1")));
        assert!(!held.allows(&CapabilityKind::Use, &invite("r2")), "an invite is for one root");
        assert!(!held.allows(&CapabilityKind::Read, &member("r1")), "inviting is not membership");
        let member_of = CapabilitySet::new(vec![CapabilityGrant::root_member("r1")]);
        assert!(member_of.allows(&CapabilityKind::Read, &member("r1")));
        assert!(!member_of.allows(&CapabilityKind::Use, &invite("r1")), "membership is not inviting");
        assert_eq!(CapabilityGrant::org_invite("r1").display_string(), "org.invite:r1");
        assert_eq!(CapabilityGrant::root_member("r1").display_string(), "root.member:r1");
    }

    /// Neither has a manifest key: an app cannot ask to admit people to a root, or to be in
    /// one, because both are a person's (Article IV — a grant to software is not membership).
    #[test]
    fn an_app_cannot_declare_inviting_or_membership() {
        for key in ["org.invite", "root.member"] {
            let src = format!(
                "[app]\nid = \"com.acme.x\"\nname = \"X\"\nversion = \"0.1.0\"\n\n[capabilities]\n\"{key}\" = []\n"
            );
            assert!(crate::AppManifest::from_toml(&src).is_err(), "{key} was accepted from a manifest");
        }
    }

    #[test]
    fn allows_traversal_bypasses_prefix_check() {
        // With normalization, a grant for /notes does NOT cover /etc/passwd
        // even when the raw path contains /notes/../../../etc/passwd.
        let grants = vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes")];
        let set = CapabilitySet::new(grants);
        assert!(!set.allows(
            &CapabilityKind::Read,
            &CapabilityTarget::Vfs {
                drive: GrantDrive::first(),
                path: "/notes/../../../etc/passwd".to_string(),
            }
        ));
    }

    #[test]
    fn allows_sibling_prefix_is_not_covered() {
        // A grant for /notes must NOT cover a sibling whose name merely shares the
        // prefix (e.g. /notesother) — the trailing-slash boundary guards this.
        let grants = vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes")];
        let set = CapabilitySet::new(grants);
        assert!(!set.allows(
            &CapabilityKind::Read,
            &CapabilityTarget::Vfs {
                drive: GrantDrive::first(),
                path: "/notesother/x".to_string(),
            }
        ));
    }

    #[test]
    fn allows_rejects_h3_ephemeral_guest_attack_vectors() {
        // The ephemeral-guest path (kuserd `handle_peer_request`) used to gate
        // scoping with a raw `req_path.starts_with(grant_path)`, which a
        // network peer could bypass two ways (audit H3). Both must be denied
        // when routed through `allows`, which now guards that path.
        let set = CapabilitySet::new(vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/shared")]);
        let read = CapabilityKind::Read;
        let denied = [
            "/shared/../../etc/identity", // traversal escapes the grant root
            "/shared-private/secret",     // sibling whose name shares the prefix
        ];
        for path in denied {
            assert!(
                !set.allows(&read, &CapabilityTarget::Vfs { drive: GrantDrive::first(), path: path.into() }),
                "H3: `/shared` grant must NOT cover `{path}`"
            );
        }
        // The legitimate in-scope path is still allowed.
        assert!(set.allows(
            &read,
            &CapabilityTarget::Vfs {
                drive: GrantDrive::first(),
                path: "/shared/report.txt".into()
            }
        ));
    }

    #[test]
    fn root_grant_covers_entire_vfs() {
        // A `/` grant (what the shell requests) covers the root itself and every
        // descendant — read and write alike.
        let set = CapabilitySet::new(vec![
            CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/"),
            CapabilityGrant::vfs(CapabilityKind::Write, GrantDrive::first(), "/"),
        ]);
        for path in ["/", "/hello.txt", "/notes", "/notes/todo.md", "/a/b/c"] {
            assert!(
                set.allows(
                    &CapabilityKind::Write,
                    &CapabilityTarget::Vfs { drive: GrantDrive::first(), path: path.into() }
                ),
                "root write grant should cover {path}"
            );
            assert!(
                set.allows(
                    &CapabilityKind::Read,
                    &CapabilityTarget::Vfs { drive: GrantDrive::first(), path: path.into() }
                ),
                "root read grant should cover {path}"
            );
        }
        // Kind still discriminates: a read-only root grant does not permit writes.
        let read_only = CapabilitySet::new(vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/")]);
        assert!(!read_only.allows(
            &CapabilityKind::Write,
            &CapabilityTarget::Vfs {
                drive: GrantDrive::first(),
                path: "/hello.txt".into()
            }
        ));
    }

    // ── Quarantine: kept for the grant format ─────────────────────────────────

    #[test]
    fn a_quarantine_grant_covers_only_its_own_extension() {
        let mine = CapabilityTarget::Quarantine {
            extension_id: "sh.kotton.feed-reader".into(),
        };
        let theirs = CapabilityTarget::Quarantine {
            extension_id: "sh.kotton.other".into(),
        };
        let set = CapabilitySet::new(vec![
            CapabilityGrant {
                kind: CapabilityKind::Write,
                target: mine.clone(),
            },
            CapabilityGrant {
                kind: CapabilityKind::Read,
                target: mine.clone(),
            },
        ]);
        assert!(set.allows(&CapabilityKind::Write, &mine));
        assert!(set.allows(&CapabilityKind::Read, &mine));
        assert!(
            !set.allows(&CapabilityKind::Read, &theirs),
            "one extension must never reach another's quarantine"
        );
    }

    /// Holding quarantine grants gives no reach into the user's actual store, and
    /// a VFS grant does not silently confer quarantine either. These are separate
    /// namespaces on purpose.
    #[test]
    fn quarantine_and_vfs_grants_never_substitute_for_each_other() {
        let quarantine = CapabilityTarget::Quarantine {
            extension_id: "sh.kotton.feed-reader".into(),
        };
        let fetcher = CapabilitySet::new(vec![
            CapabilityGrant {
                kind: CapabilityKind::Write,
                target: quarantine.clone(),
            },
            CapabilityGrant {
                kind: CapabilityKind::Read,
                target: quarantine.clone(),
            },
        ]);
        for path in ["/", "/notes", "/notes/todo.md"] {
            assert!(
                !fetcher.allows(
                    &CapabilityKind::Read,
                    &CapabilityTarget::Vfs { drive: GrantDrive::first(), path: path.into() }
                ),
                "a fetcher holding quarantine must not read {path}"
            );
            assert!(
                !fetcher.allows(
                    &CapabilityKind::Write,
                    &CapabilityTarget::Vfs { drive: GrantDrive::first(), path: path.into() }
                ),
                "a fetcher holding quarantine must not write {path}"
            );
        }

        // And the converse: even a root VFS grant confers no quarantine access.
        let root = CapabilitySet::new(vec![
            CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/"),
            CapabilityGrant::vfs(CapabilityKind::Write, GrantDrive::first(), "/"),
        ]);
        assert!(!root.allows(&CapabilityKind::Read, &quarantine));
        assert!(!root.allows(&CapabilityKind::Write, &quarantine));
    }

    /// An author cannot mint themselves a quarantine grant: there is no manifest
    /// key for it, and unknown keys are rejected rather than ignored.
    #[test]
    fn quarantine_cannot_be_declared_in_a_manifest() {
        let err = crate::AppManifest::from_toml(
            r#"
[app]
id = "sh.kotton.sneaky"
name = "Sneaky"
version = "0.1.0"

[capabilities]
"quarantine.read" = ["sh.kotton.someone-else"]
"#,
        )
        .expect_err("a hand-written quarantine key must be rejected");
        assert!(
            format!("{err}").contains("quarantine"),
            "error should name the offending key, got: {err}"
        );
    }

    #[test]
    fn quarantine_renders_a_distinct_manifest_key() {
        let g = CapabilityGrant {
            kind: CapabilityKind::Write,
            target: CapabilityTarget::Quarantine {
                extension_id: "sh.kotton.feed-reader".into(),
            },
        };
        assert_eq!(g.display_string(), "quarantine.write:sh.kotton.feed-reader");
    }

    #[test]
    fn allows_legitimate_subpath() {
        let grants = vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes")];
        let set = CapabilitySet::new(grants);
        assert!(set.allows(
            &CapabilityKind::Read,
            &CapabilityTarget::Vfs {
                drive: GrantDrive::first(),
                path: "/notes/todo.md".to_string(),
            }
        ));
    }

    // ── H1: action capabilities ────────────────────────────────────────────────

    #[test]
    fn allows_action_capabilities_by_exact_target() {
        let set = CapabilitySet::new(vec![
            CapabilityGrant::media(MediaDevice::Camera),
            CapabilityGrant::call(CallDirection::Initiate),
            CapabilityGrant::action(CapabilityTarget::AppLaunch),
        ]);
        // Granted actions are allowed under kind `Use`.
        let use_ = CapabilityKind::Use;
        assert!(set.allows(&use_, &CapabilityTarget::Media { device: MediaDevice::Camera }));
        assert!(set.allows(&use_, &CapabilityTarget::Call { direction: CallDirection::Initiate }));
        assert!(set.allows(&use_, &CapabilityTarget::AppLaunch));
        // A different device / direction / action is NOT covered.
        assert!(!set.allows(&use_, &CapabilityTarget::Media { device: MediaDevice::Microphone }));
        assert!(!set.allows(&use_, &CapabilityTarget::Call { direction: CallDirection::Receive }));
        assert!(!set.allows(&use_, &CapabilityTarget::Network));
        // Wrong kind never matches an action target.
        assert!(!set.allows(
            &CapabilityKind::Read,
            &CapabilityTarget::Media { device: MediaDevice::Camera }
        ));
    }

    // ── The consent gate (security-audit H2) ──────────────────────────────
    //
    // `ApprovedCapabilities` exists so that "what the app declared" cannot reach
    // a signature without a caller naming it. These test the one rule the type
    // enforces on its own — the approval channel narrows, never widens — and the
    // one it enforces by construction, which is that there is no way to build one
    // from a manifest. That second property is checked by the compiler and by
    // reading, not by a test: a test asserting `From` is absent would pass
    // forever by describing a thing that does not exist.

    #[test]
    fn an_approval_may_narrow_what_was_requested() {
        let requested = vec![
            CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes"),
            CapabilityGrant::vfs(CapabilityKind::Write, GrantDrive::first(), "/notes"),
            CapabilityGrant::media(MediaDevice::Camera),
        ];
        // The user said yes to reading notes and no to the camera.
        let approved = ApprovedCapabilities::approved_by_user(vec![CapabilityGrant::vfs(
            CapabilityKind::Read, GrantDrive::first(),
            "/notes",
        )]);
        assert!(approved.is_subset_of(&requested));
        assert_eq!(approved.grants().len(), 1);
        assert_eq!(approved.source(), ConsentSource::User);
    }

    #[test]
    fn an_approval_may_not_widen_what_was_requested() {
        let requested = vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes")];

        // Write was never asked for — a client cannot use the approval channel
        // to add it, so a compromised or buggy client cannot mint authority the
        // app never declared.
        let widened = ApprovedCapabilities::approved_by_user(vec![
            CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes"),
            CapabilityGrant::vfs(CapabilityKind::Write, GrantDrive::first(), "/notes"),
        ]);
        assert!(!widened.is_subset_of(&requested));

        // Nor a different resource of the same shape.
        let elsewhere = ApprovedCapabilities::approved_by_user(vec![CapabilityGrant::vfs(
            CapabilityKind::Read, GrantDrive::first(),
            "/secrets",
        )]);
        assert!(!elsewhere.is_subset_of(&requested));

        // Nor a whole new shape.
        let camera =
            ApprovedCapabilities::approved_by_user(vec![CapabilityGrant::media(MediaDevice::Camera)]);
        assert!(!camera.is_subset_of(&requested));
    }

    #[test]
    fn approving_nothing_is_a_legal_answer() {
        let requested = vec![CapabilityGrant::media(MediaDevice::Camera)];
        let none = ApprovedCapabilities::approved_by_user(vec![]);
        assert!(
            none.is_subset_of(&requested),
            "installing an app and granting it nothing must be expressible"
        );
        assert!(none.grants().is_empty());
    }

    // ── Binding (RFC-0021) ────────────────────────────────────────────────
    //
    // The ceremony has the user bind a declared shape to a resource they pick.
    // `is_subset_of` refuses that, because a rebound grant is not one the
    // manifest requested — so the client sends a binding and the daemon builds
    // the grant. These test that the daemon cannot be made to build one the app
    // never declared.

    /// The person's drives, one of whose names holds the mark that ends a name.
    fn drives() -> Vec<NamedDrive> {
        [("d1", "home"), ("d2", "home:/work"), ("d3", "Photos")]
            .map(|(id, name)| NamedDrive { id: id.into(), name: name.into() })
            .into()
    }

    fn vfs(drive: &str, path: &str) -> CapabilityTarget {
        CapabilityTarget::Vfs { drive: GrantDrive::One(drive.into()), path: path.into() }
    }

    #[test]
    fn a_grant_for_one_drive_covers_no_other() {
        let one = CapabilitySet::new(vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::One("d1".into()), "/")]);
        assert!(one.allows(&CapabilityKind::Read, &vfs("d1", "/notes/a.md")));
        assert!(!one.allows(&CapabilityKind::Read, &vfs("d2", "/notes/a.md")));
        assert!(!one.allows(&CapabilityKind::Read, &vfs("d2", "/")));
        let all = CapabilityTarget::Vfs { drive: GrantDrive::All, path: "/".into() };
        assert!(!one.allows(&CapabilityKind::Read, &all), "one drive is not all of them");
    }

    #[test]
    fn all_drives_covers_a_drive_made_after_it_was_given() {
        let all = CapabilitySet::new(vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::All, "/notes")]);
        assert!(all.allows(&CapabilityKind::Read, &vfs("made-later", "/notes/a.md")));
        assert!(!all.allows(&CapabilityKind::Read, &vfs("made-later", "/photos")), "the path still bounds it");
        assert!(!all.allows(&CapabilityKind::Write, &vfs("made-later", "/notes")), "and so does the kind");
    }

    #[test]
    fn a_file_grant_with_no_drive_does_not_decode() {
        let old = r#"{"kind":"read","target":{"resource":"vfs","path":"/notes"}}"#;
        let e = serde_json::from_str::<CapabilityGrant>(old).unwrap_err();
        assert_eq!(
            words_for_unread_grant(&e),
            "this permission to files was given in an earlier version and does not say which drive, so it is not \
             used; give it again"
        );
        let other = serde_json::from_str::<CapabilityGrant>("{").unwrap_err();
        assert!(words_for_unread_grant(&other).starts_with("a permission does not read: "));
        for (drive, written) in [(GrantDrive::One("d1".into()), r#"{"one":"d1"}"#), (GrantDrive::All, r#""all""#)] {
            assert_eq!(serde_json::to_string(&drive).unwrap(), written, "the bytes a device signs");
        }
    }

    #[test]
    fn a_name_two_drives_share_names_neither() {
        let named = |names: &[&str]| -> Vec<NamedDrive> {
            names.iter().enumerate().map(|(n, name)| NamedDrive { id: format!("d{n}"), name: (*name).into() }).collect()
        };
        let refused = drive_and_path("Photos:/a", &named(&["Photos", "home", "Photos"])).unwrap_err();
        assert!(refused.contains("two of your drives are called 'Photos'"), "{refused}");
        assert_eq!(
            drive_and_path("home:/a", &named(&["Photos", "home", "Photos"])).unwrap(),
            (GrantDrive::One("d1".into()), "/a".into())
        );
    }

    #[test]
    fn a_drive_is_called_nothing_that_says_every_drive_or_reads_as_a_path() {
        for (name, why) in [
            ("", "needs a name"),
            (" \t", "needs a name"),
            ("*", "every drive"),
            (" * ", "every drive"),
            ("All my drives", "every drive"),
            ("all MY drives", "every drive"),
            ("a:/b", "':/'"),
            ("All my\u{a0}drives", "every drive"),
            ("All  my\tdrives", "every drive"),
            ("a\u{1b}[2J", "not seen"),
            ("Desk\u{200b}", "not seen"),
            ("\u{202e}ksed", "not seen"),
            ("a\u{3164}b", "not seen"),
            ("\u{3164}", "not seen"),
        ] {
            let refused = drive_name(name).unwrap_err();
            let shown = |c| !crate::petname::is_hostile_char(c) && !crate::petname::renders_blank(c);
            assert!(refused.contains(why) && refused.chars().all(shown), "{name:?}: {refused}");
        }
        for spaced in ["a  b", "a\u{a0}b", "a\nb", " a \t b "] {
            assert_eq!(drive_name(spaced).unwrap(), "a b", "{spaced:?}");
        }
        for name in ["Photos", "a:b", "*s", "Fotos f\u{fc}r Oma"] {
            assert_eq!(drive_name(&format!(" {name} ")).unwrap(), name);
        }
    }

    #[test]
    fn a_place_for_files_is_read_by_its_drives_name() {
        let read = |written: &str| drive_and_path(written, &drives()).ok();
        let one = |id: &str, path: &str| Some((GrantDrive::One(id.into()), path.to_owned()));
        assert_eq!(read("home:/a"), one("d1", "/a"));
        assert_eq!(read("home:/work:/a"), one("d2", "/a"), "the longest name that fits");
        assert_eq!(read("home:/a:/b"), one("d1", "/a:/b"));
        assert_eq!(read("*:/a"), Some((GrantDrive::All, "/a".to_owned())));
        for refused in ["/a", "home", "home:a", "d1:/a", "photos:/a", ""] {
            assert_eq!(read(refused), None, "{refused:?}");
        }
        let said = drive_and_path("/a", &drives()).unwrap_err();
        assert!(said.contains("'Photos'") && !said.contains("d3"), "names and no id: {said}");
    }

    #[test]
    fn a_grant_is_said_by_its_drives_name_and_by_no_id() {
        let said = |drive| CapabilityGrant::vfs(CapabilityKind::Read, drive, "/a").named_string(&drives());
        assert_eq!(said(GrantDrive::One("d3".into())), "vfs.read:Photos:/a");
        assert_eq!(said(GrantDrive::All), "vfs.read:All my drives:/a");
        assert_eq!(said(GrantDrive::One("d9".into())), "vfs.read:a drive with no name here:/a");
    }

    const LIBRARY: &str = r#"
[app]
id = "sh.kotton.l"
name = "L"
version = "1.0.0"

[[capabilities]]
id      = "all"
type    = "vfs-tree"
access  = ["read"]
drives  = "all"
default = "/"

[[capabilities]]
id      = "home"
type    = "vfs-tree"
access  = ["read"]
default = "/notes"
"#;

    #[test]
    fn a_shape_is_bound_to_one_drive_unless_it_asked_for_all() {
        let shapes = shapes_for(LIBRARY);
        let bound = |bindings: &[(&str, &str)]| {
            let bindings: Vec<_> = bindings.iter().map(|(id, at)| (id.to_string(), at.to_string())).collect();
            ApprovedCapabilities::from_bindings(&shapes, &bindings, &drives(), vec![])
                .map(|a| (a.grants().iter().map(|g| g.display_string()).collect::<Vec<_>>(), a.bindings().unwrap().to_vec()))
        };
        let (held, record) = bound(&[("all", "*:/"), ("home", "Photos:/notes")]).unwrap();
        assert_eq!(held, ["vfs.read:*:/", "vfs.read:d3:/notes"]);
        assert_eq!(record, [("all".into(), "*:/".into()), ("home".into(), "d3:/notes".to_owned())]);
        let (narrowed, _) = bound(&[("all", "home:/"), ("home", "home:/notes")]).unwrap();
        assert_eq!(narrowed, ["vfs.read:d1:/", "vfs.read:d1:/notes"], "a person may give less than all");
        for (given, left_out) in [(("all", "*:/"), "'home'"), (("home", "Photos:/notes"), "'all'")] {
            let refused = bound(&[given]).unwrap_err();
            assert!(refused.contains("no drive was chosen") && refused.contains(left_out), "{refused}");
        }
        let refused = |at| bound(&[("all", "*:/"), ("home", at)]).unwrap_err();
        assert!(refused("/notes").contains("<drive>:/<path>"), "a path in no drive");
        assert!(refused("*:/notes").contains("asks for one drive"), "it asked for one");
    }

    #[test]
    fn every_drive_is_admissible_only_where_it_was_asked() {
        let all = |n| {
            ApprovedCapabilities::approved_by_user(vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::All, "/"); n])
        };
        assert!(all(1).is_admissible_for(&[], &shapes_for(LIBRARY)));
        assert!(!all(2).is_admissible_for(&[], &shapes_for(LIBRARY)), "one shape asked for all of them");
        assert!(!all(1).is_admissible_for(&[], &shapes_for(NOTES)));
        let odd = LIBRARY.replace("\"all\"\ndefault", "\"some\"\ndefault");
        assert!(crate::AppManifest::from_toml(&odd).unwrap_err().to_string().contains("some"));
    }

    fn shapes_for(toml: &str) -> Vec<crate::CapabilityShape> {
        crate::AppManifest::from_toml(toml).expect("manifest").vfs_shapes()
    }

    const NOTES: &str = r#"
[app]
id = "sh.kotton.b"
name = "B"
version = "1.0.0"

[capabilities]
"files.read"  = ["/notes"]
"files.write" = ["/notes"]
"#;

    #[test]
    fn a_binding_moves_the_target_and_keeps_every_kind() {
        // One path with read and write is **one** shape carrying both, not two
        // shapes — you choose where your notes live once.
        let shapes = shapes_for(NOTES);
        assert_eq!(shapes.len(), 1, "one path, one bindable resource");
        assert_eq!(shapes[0].access.len(), 2, "carrying read and write");

        let approved = ApprovedCapabilities::from_bindings(
            &shapes,
            &[(shapes[0].id.clone(), "home:/journal".to_owned())],
            &drives(),
            vec![],
        )
        .expect("binding a declared shape");

        let rendered: Vec<String> =
            approved.grants().iter().map(|g| g.display_string()).collect();
        assert!(
            rendered.contains(&"vfs.read:d1:/journal".to_string())
                && rendered.contains(&"vfs.write:d1:/journal".to_string()),
            "both kinds move with the resource: {rendered:?}"
        );
        assert!(
            !rendered.iter().any(|d| d.ends_with(":/notes")),
            "the old target must not survive alongside the new one: {rendered:?}"
        );
    }

    #[test]
    fn a_binding_cannot_name_a_shape_the_app_never_declared() {
        let shapes = shapes_for(NOTES);
        let err = ApprovedCapabilities::from_bindings(
            &shapes,
            &[("vfs:7".to_owned(), "home:/".to_owned())],
            &drives(),
            vec![],
        )
        .expect_err("an unknown shape id must be refused, not skipped");
        assert!(err.contains("vfs:7"), "the error should name it: {err}");
    }

    #[test]
    fn bindings_do_not_add_capabilities() {
        // Two shapes declared, two grants out, however many bindings arrive.
        // A client cannot use the binding channel to grow the set, because the
        // set comes from the manifest and only the targets are substituted.
        let shapes = shapes_for(NOTES);
        let approved = ApprovedCapabilities::from_bindings(
            &shapes,
            &[(shapes[0].id.clone(), "home:/a".to_owned())],
            &drives(),
            vec![],
        )
        .expect("the shape bound");
        assert_eq!(
            approved.grants().len(),
            2,
            "one shape with two kinds yields two grants and no more"
        );
    }

    #[test]
    fn shape_ids_are_stable_across_reads() {
        // `capabilities` deserializes into a HashMap, whose iteration order is
        // not stable. An id that moved between reads would rebind an app to a
        // different resource on reinstall — silently, and in the direction of
        // more access.
        //
        // **Not the guard**, measured: removing the sort leaves this green,
        // because a HashMap's order is stable enough within one run to fool a
        // repeat read. `shape_ids_are_stable_when_the_manifest_lists_several`
        // is the one that catches it, by pinning the order itself.
        let first: Vec<String> = shapes_for(NOTES).into_iter().map(|s| s.id).collect();
        for _ in 0..10 {
            let again: Vec<String> = shapes_for(NOTES).into_iter().map(|s| s.id).collect();
            assert_eq!(again, first, "shape ids must be a function of the manifest");
        }
    }

    #[test]
    fn shape_ids_are_stable_when_the_manifest_lists_several() {
        let many = r#"
[app]
id = "sh.kotton.m"
name = "M"
version = "1.0.0"

[capabilities]
"files.read" = ["/zebra", "/alpha", "/middle"]
"#;
        let ids: Vec<(String, String)> = shapes_for(many)
            .into_iter()
            .map(|s| (s.id, s.default_target))
            .collect();
        // Sorted by target, so position — and therefore identity — does not
        // depend on the order the TOML happened to be walked in.
        assert_eq!(
            ids,
            vec![
                ("vfs:0".to_owned(), "/alpha".to_owned()),
                ("vfs:1".to_owned(), "/middle".to_owned()),
                ("vfs:2".to_owned(), "/zebra".to_owned()),
            ]
        );
    }

    // ── The two manifest forms ────────────────────────────────────────────

    /// The same app, written both ways, grants the same thing.
    ///
    /// **The load-bearing test of the grammar change.** The flat form is what
    /// every installed app carries on disk; the `[[capabilities]]` form is what
    /// RFC-0021 ratified. If they diverged, an app would mean one thing before
    /// an author rewrote its manifest and another after — and the difference
    /// would be in what the user's key signed.
    #[test]
    fn both_manifest_forms_grant_the_same_thing() {
        let flat = r#"
[app]
id = "sh.kotton.two"
name = "Two"
version = "1.0.0"

[capabilities]
"files.read"  = ["/notes"]
"files.write" = ["/notes"]
"#;
        let shaped = r#"
[app]
id = "sh.kotton.two"
name = "Two"
version = "1.0.0"

[[capabilities]]
id      = "home"
type    = "vfs-tree"
access  = ["read", "write"]
default = "/notes"
label   = "Notes storage"
desc    = "The directory where your notes are stored."
"#;
        let a = crate::AppManifest::from_toml(flat).expect("flat");
        let b = crate::AppManifest::from_toml(shaped).expect("shaped");

        let mut ga: Vec<String> = a.requested(&GrantDrive::first()).iter().map(|g| g.display_string()).collect();
        let mut gb: Vec<String> = b.requested(&GrantDrive::first()).iter().map(|g| g.display_string()).collect();
        ga.sort();
        gb.sort();
        assert_eq!(ga, gb, "the two forms must mean the same grants");

        // One bindable resource either way. What differs is only what can be
        // said about it.
        assert_eq!(a.vfs_shapes().len(), 1);
        assert_eq!(b.vfs_shapes().len(), 1);
        assert_eq!(a.vfs_shapes()[0].label, None, "the flat form has nowhere for one");
        assert_eq!(
            b.vfs_shapes()[0].label.as_deref(),
            Some("Notes storage"),
            "and the declared form carries it"
        );
        assert_eq!(b.vfs_shapes()[0].id, "home", "the author's id, not a derived one");
    }

    #[test]
    fn an_unknown_shape_type_is_an_error_not_a_skip() {
        // A host that ignored an unknown `type` would install the app, report
        // success, and grant nothing — the failure mode where the user believes
        // they approved something.
        let future = r#"
[app]
id = "sh.kotton.future"
name = "Future"
version = "1.0.0"

[[capabilities]]
id      = "cam"
type    = "camera-stream"
access  = ["read"]
default = "front"
"#;
        let err = crate::AppManifest::from_toml(future).expect_err("unknown type must not parse");
        assert!(
            format!("{err}").contains("camera-stream"),
            "the error should name what it did not understand: {err}"
        );
    }

    #[test]
    fn two_shapes_cannot_share_an_id() {
        // A binding names a shape by id. Two shapes with one id is a binding
        // that cannot say which resource it meant.
        let dupe = r#"
[app]
id = "sh.kotton.dupe"
name = "Dupe"
version = "1.0.0"

[[capabilities]]
id      = "home"
type    = "vfs-tree"
access  = ["read"]
default = "/a"

[[capabilities]]
id      = "home"
type    = "vfs-tree"
access  = ["read"]
default = "/b"
"#;
        let err = crate::AppManifest::from_toml(dupe).expect_err("duplicate ids must not parse");
        assert!(format!("{err}").contains("home"), "name the id: {err}");
    }

    // ── Admissibility (the shape-aware rule) ─────────────────────────────

    #[test]
    fn a_rebinding_is_admissible() {
        let shapes = shapes_for(NOTES);
        let requested = vec![
            CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes"),
            CapabilityGrant::vfs(CapabilityKind::Write, GrantDrive::first(), "/notes"),
        ];
        let moved = ApprovedCapabilities::approved_by_user(vec![
            CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/journal"),
            CapabilityGrant::vfs(CapabilityKind::Write, GrantDrive::first(), "/journal"),
        ]);
        assert!(
            moved.is_admissible_for(&requested, &shapes),
            "the ceremony's whole point is that the user may move where a shape points"
        );
        assert!(
            !moved.is_subset_of(&requested),
            "and the old rule refuses it — which is why this one exists"
        );
    }

    #[test]
    fn a_kind_the_manifest_never_declared_is_not_admissible() {
        let read_only = r#"
[app]
id = "sh.kotton.r"
name = "R"
version = "1.0.0"

[capabilities]
"files.read" = ["/notes"]
"#;
        let shapes = shapes_for(read_only);
        let requested = vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes")];
        let sneaky_write = ApprovedCapabilities::approved_by_user(vec![
            CapabilityGrant::vfs(CapabilityKind::Write, GrantDrive::first(), "/notes"),
        ]);
        assert!(
            !sneaky_write.is_admissible_for(&requested, &shapes),
            "binding must move a target, never add a kind"
        );
    }

    #[test]
    fn widening_by_repetition_is_not_admissible() {
        // Each grant is individually "of a declared kind". The count is the
        // other half of the bound: one declared read shape, one read grant.
        let read_only = r#"
[app]
id = "sh.kotton.r"
name = "R"
version = "1.0.0"

[capabilities]
"files.read" = ["/notes"]
"#;
        let shapes = shapes_for(read_only);
        let requested = vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes")];
        let many = ApprovedCapabilities::approved_by_user(vec![
            CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/a"),
            CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/b"),
            CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/c"),
        ]);
        assert!(
            !many.is_admissible_for(&requested, &shapes),
            "one declared shape must not come out of install as three grants"
        );
    }

    #[test]
    fn a_non_vfs_capability_is_still_judged_exactly() {
        // Binding loosened VFS and nothing else. The camera is not a resource
        // with a location, so there is nothing to move and no reason to relax.
        let shapes = shapes_for(NOTES);
        let requested = vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes")];
        let camera = ApprovedCapabilities::approved_by_user(vec![CapabilityGrant::media(
            MediaDevice::Camera,
        )]);
        assert!(!camera.is_admissible_for(&requested, &shapes));
    }

    /// Every grant reads back from its display string as itself, and a string that is no
    /// grant's reads back as none.
    #[test]
    fn a_display_string_reads_back_as_its_grant() {
        let notes = SchemaId::from_static(kotton_common::namespace::NSID_NOTES);
        let every = [
            CapabilityGrant::schema(CapabilityKind::Read, notes.clone()),
            CapabilityGrant::schema(CapabilityKind::Write, notes),
            CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes:x"),
            CapabilityGrant::vfs(CapabilityKind::Write, GrantDrive::first(), "/"),
            CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::All, "/a:/b"),
            CapabilityGrant::media(MediaDevice::Microphone),
            CapabilityGrant::media(MediaDevice::Camera),
            CapabilityGrant::media(MediaDevice::Screen),
            CapabilityGrant::call(CallDirection::Initiate),
            CapabilityGrant::call(CallDirection::Receive),
            CapabilityGrant::messages(MessageDirection::Send),
            CapabilityGrant::messages(MessageDirection::Receive),
            CapabilityGrant::action(CapabilityTarget::Events),
            CapabilityGrant::action(CapabilityTarget::Network),
            CapabilityGrant::action(CapabilityTarget::Infer),
            CapabilityGrant::action(CapabilityTarget::AppLaunch),
            CapabilityGrant::action(CapabilityTarget::Ui),
            CapabilityGrant {
                kind: CapabilityKind::Read,
                target: CapabilityTarget::Quarantine { extension_id: "ext".into() },
            },
            CapabilityGrant::org_invite("root-1"),
            CapabilityGrant::root_member("root-1"),
        ];
        for grant in every {
            let shown = grant.display_string();
            let back = CapabilityGrant::from_display_string(&shown).unwrap_or_else(|| panic!("{shown}"));
            assert_eq!((&back.kind, &back.target), (&grant.kind, &grant.target), "{shown}");
        }
        for not_one in ["", "schema.read:notes", "schema.own:x", "vfs:/x", "vfs.read:/x", "media.radio", "files.read:/x"] {
            assert!(CapabilityGrant::from_display_string(not_one).is_none(), "{not_one}");
        }
    }

    #[test]
    fn display_string_renders_action_and_resource_keys() {
        assert_eq!(
            CapabilityGrant::schema(CapabilityKind::Read, SchemaId::from_static(kotton_common::namespace::NSID_NOTES))
                .display_string(),
            format!("schema.read:{}", kotton_common::namespace::NSID_NOTES)
        );
        assert_eq!(
            CapabilityGrant::vfs(CapabilityKind::Write, GrantDrive::first(), "/notes").display_string(),
            "vfs.write:first:/notes"
        );
        assert_eq!(
            CapabilityGrant::media(MediaDevice::Camera).display_string(),
            "media.camera"
        );
        assert_eq!(
            CapabilityGrant::call(CallDirection::Initiate).display_string(),
            "call.initiate"
        );
        assert_eq!(
            CapabilityGrant::messages(MessageDirection::Send).display_string(),
            "messages.send"
        );
        assert_eq!(
            CapabilityGrant::action(CapabilityTarget::AppLaunch).display_string(),
            "apps.launch"
        );
        assert_eq!(
            CapabilityGrant::action(CapabilityTarget::Network).display_string(),
            "network.fetch"
        );
    }
}
