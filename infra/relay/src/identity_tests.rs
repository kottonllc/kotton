// SPDX-License-Identifier: AGPL-3.0-or-later
//! The relay's own key: kept where the relay keeps it, and signing nothing.

use std::sync::Arc;

use crate::admission::Admission;
use crate::circuit::Circuits;
use crate::identity::{RelayKey, KEY_FILE};
use crate::rule_tests::state_dir;
use crate::server::{build_router, AppState};

/// Clause 1: the first start makes the key beside `rule.json`, readable by the
/// relay's user alone, and a second start finds that key rather than making
/// another — a relay that restarts is the same relay.
#[test]
fn two_starts_keep_one_key_beside_the_rule_and_only_its_user_reads_it() {
    let dir = state_dir();
    // The rule's file is there first, as it is on a relay that already ran.
    Admission::open(&dir).unwrap();

    let first = RelayKey::open(&dir).unwrap().public_hex();
    let path = dir.join(KEY_FILE);
    assert!(path.is_file(), "the key is kept in the state directory");
    assert_eq!(path.parent(), Some(dir.as_path()), "beside the rule, not elsewhere");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the key is the relay user's alone");
    }
    let on_disk = std::fs::read(&path).unwrap();

    let second = RelayKey::open(&dir).unwrap().public_hex();
    assert_eq!(first, second, "a second start keeps the key the first made");
    assert_eq!(std::fs::read(&path).unwrap(), on_disk, "and does not rewrite it");
}

/// A key file that does not read as a key refuses the start: a new key would be
/// the relay silently becoming a stranger to everyone who knows it.
#[test]
fn a_key_that_does_not_read_refuses_the_start_rather_than_making_another() {
    let dir = state_dir();
    std::fs::write(dir.join(KEY_FILE), b"not a key").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir.join(KEY_FILE), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let err = RelayKey::open(&dir).err().expect("a bad key file refuses the start");
    assert!(err.to_string().contains(KEY_FILE), "the refusal names the file: {err}");
    assert_eq!(std::fs::read(dir.join(KEY_FILE)).unwrap(), b"not a key", "and leaves it for the operator");
}

/// A key file anyone else can read is not the relay's alone, and the relay says
/// so rather than proving a key someone else may hold.
#[cfg(unix)]
#[test]
fn a_key_others_can_read_refuses_the_start() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = state_dir();
    RelayKey::open(&dir).unwrap();
    std::fs::set_permissions(dir.join(KEY_FILE), std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = RelayKey::open(&dir).err().expect("a key others can read refuses the start");
    assert!(err.to_string().contains("0600"), "the refusal says the mode it wants: {err}");
}

/// A key file that is a link, or not a regular file, refuses the start: a link
/// would let whoever can place one in the state directory choose the key the
/// relay proves, or where a first start writes it. Planted by the assessment of
/// 2026-09-29, which found `O_NOFOLLOW` and the regular-file check each
/// removable with every test green.
#[cfg(unix)]
#[test]
fn a_key_file_that_is_a_link_or_not_a_file_refuses_the_start() {
    use std::os::unix::fs::PermissionsExt as _;
    // A link to a good key, kept 0600 elsewhere: followed, it would start.
    let dir = state_dir();
    let elsewhere = state_dir();
    let good = RelayKey::open(&elsewhere).unwrap().public_hex();
    std::os::unix::fs::symlink(elsewhere.join(KEY_FILE), dir.join(KEY_FILE)).unwrap();
    let err = RelayKey::open(&dir).err().expect("a linked key refuses the start");
    assert!(err.to_string().contains(KEY_FILE), "the refusal names the file: {err}");
    assert_eq!(RelayKey::open(&elsewhere).unwrap().public_hex(), good, "and the linked key is untouched");

    // A link to nowhere: followed, the first start would write the key through it.
    let dir = state_dir();
    let target = state_dir().join("planted");
    std::os::unix::fs::symlink(&target, dir.join(KEY_FILE)).unwrap();
    assert!(RelayKey::open(&dir).is_err(), "a dangling link refuses the start");
    assert!(!target.exists(), "and no key is written where it points");

    // A directory where the key should be.
    let dir = state_dir();
    std::fs::create_dir(dir.join(KEY_FILE)).unwrap();
    std::fs::set_permissions(dir.join(KEY_FILE), std::fs::Permissions::from_mode(0o700)).unwrap();
    let err = RelayKey::open(&dir).err().expect("a directory is not the relay's key");
    assert!(err.to_string().contains("not a regular file"), "the refusal says why: {err}");
}

/// **The relay's key signs nothing** (kotton-protocol, "A relay's key has one use, and a channel
/// is not continued"): every route the router names, read from `server.rs` itself so a route
/// added later is asked too, is asked by `GET` and by `POST`, the operator's door with a request
/// its operator signed so it answers in full, and no answer carries a signature: no field named
/// for one, and no value of a signature's length in hex or base64url. What a device once asked a
/// relay to sign for is a path the relay has no route for, answered as any such path is. And the
/// domain such a signature was made under is in no file of `core/wire`.
#[tokio::test]
async fn the_relays_key_signs_nothing() {
    let operator = crate::rule_tests::Operator::new();
    let state = Arc::new(AppState {
        admission: Admission::in_memory(&operator.hex(), Default::default()),
        circuits: Circuits::new(),
        identity: RelayKey::from_bytes([7u8; 32]),
        clock: Default::default(),
        unasked: Default::default(),
        outward: Default::default(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move { axum::serve(listener, build_router(state)).await.unwrap() });

    let routes: Vec<String> = include_str!("server.rs")
        .split(".route(\"")
        .skip(1)
        .filter_map(|rest| rest.split_once('"').map(|(path, _)| path.to_owned()))
        .map(|path| path.split('/').map(|seg| if seg.starts_with(':') { "x" } else { seg }).collect::<Vec<_>>().join("/"))
        .collect();
    assert!(routes.len() >= 5 && routes.iter().any(|r| r == "/relay"), "the routes are read from the router: {routes:?}");
    let named_for_a_signature = |body: &str| {
        let lower = body.to_ascii_lowercase();
        lower.contains("\"sig\"") || lower.contains("signature")
    };
    // A signature is 64 bytes: 128 hex digits, or 86 base64url characters.
    let of_a_signatures_length = |body: &str| {
        body.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .any(|run| (run.len() >= 128 && run.bytes().all(|b| b.is_ascii_hexdigit())) || run.len() == 86)
    };
    let mut asked = Vec::new();
    for route in routes.iter().map(String::as_str).chain(["/identity", "/identity?nonce=00"]) {
        for method in ["GET", "POST"] {
            let (status, body) = if route == "/operator" && method == "POST" {
                let read = kotton_wire::rendezvous::RelayOperatorRequest::ReadRule;
                crate::rule_tests::operator_says(&addr, &operator, &read, crate::rule_tests::now()).await
            } else {
                crate::rule_tests::http(&addr, method, route, None, b"").await
            };
            assert!(!named_for_a_signature(&body), "{method} {route} answered with a signature: {body}");
            assert!(!of_a_signatures_length(&body), "{method} {route} answered a value a signature's length: {body}");
            asked.push((method, route.to_owned(), status));
        }
    }
    assert!(asked.contains(&("POST", "/operator".to_owned(), 200)), "the operator's door answered in full: {asked:?}");
    for path in ["/identity", "/identity?nonce=00"] {
        let (status, _) = crate::rule_tests::http(&addr, "GET", path, None, b"").await;
        let (nowhere, _) = crate::rule_tests::http(&addr, "GET", "/no-such-route", None, b"").await;
        assert_eq!((status, nowhere), (404, 404), "{path} is a path the relay has no route for");
    }

    let domain = concat!("kotton-relay-", "identity");
    let wire = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../core/wire");
    let mut dirs = vec![wire.clone()];
    let mut read = 0;
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if let Ok(text) = std::fs::read_to_string(&path) {
                read += 1;
                assert!(!text.contains(domain), "{} holds the domain a relay's signature was made under", path.display());
            }
        }
    }
    assert!(read > 10, "core/wire's files were read at {}", wire.display());
}

/// The routes the router names, read from `server.rs` itself so a route added later is read too,
/// each with its handler's name, a path parameter written as `x`.
fn routes_of_the_router() -> Vec<(String, String)> {
    include_str!("server.rs")
        .split(".route(\"")
        .skip(1)
        .filter_map(|rest| {
            let (path, after) = rest.split_once('"')?;
            let handler = after.split_once('(')?.1.split([')', ',']).next()?.trim();
            let handler = handler.rsplit("::").next()?.to_owned();
            let path = path.split('/').map(|seg| if seg.starts_with(':') { "x" } else { seg }).collect::<Vec<_>>().join("/");
            Some((path, handler))
        })
        .collect()
}

/// The source of the function `name` in `src`, from its `fn` to the next item.
fn source_of<'a>(src: &'a str, name: &str) -> &'a str {
    let at = src.find(&format!("fn {name}(")).unwrap_or_else(|| panic!("no fn {name}"));
    let rest = &src[at..];
    let end = rest[1..].find("\nfn ").or_else(|| rest[1..].find("\npub fn ")).or_else(|| rest[1..].find("\nasync fn ")).or_else(|| rest[1..].find("\npub async fn ")).map_or(rest.len(), |e| e + 1);
    &rest[..end]
}

/// **No route of the relay reads a label, a signature or a tag from a header** (kotton-protocol,
/// "A relay answers every ask under its key"; the relay keeps no address for a label and answers
/// none, so the routes that read one are gone). Every route the router names is read from
/// `server.rs`, and each handler's source is read: none takes the request's headers, but the
/// operator's door, which reads its operator's own scheme (a key, a time and a signature over its
/// body) and is no ask. Each route is asked by `GET` and by `POST` with a header and a body that
/// carry a label, a signature and a tag, and answers as it does with neither; the paths the
/// address exchange was asked at are paths with no route.
#[tokio::test]
async fn no_route_of_the_relay_reads_a_label_a_signature_or_a_tag_from_a_header() {
    let operator = crate::rule_tests::Operator::new();
    let state = Arc::new(AppState {
        admission: Admission::in_memory(&operator.hex(), Default::default()),
        circuits: Circuits::new(),
        identity: RelayKey::from_bytes([7u8; 32]),
        clock: Default::default(),
        unasked: Default::default(),
        outward: Default::default(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move { axum::serve(listener, build_router(state)).await.unwrap() });

    let routes = routes_of_the_router();
    assert!(routes.len() >= 5 && routes.iter().any(|(r, _)| r == "/relay"), "the routes are read from the router: {routes:?}");
    let server = include_str!("server.rs");
    let channel = include_str!("channel.rs");
    for (route, handler) in &routes {
        let src = if handler == "channel_handler" { source_of(channel, handler) } else { source_of(server, handler) };
        let reads_headers = src.contains("HeaderMap") || src.contains("headers") || src.contains("Authorization");
        if route == "/operator" {
            assert!(reads_headers, "the operator's door reads its operator's header: {src}");
        } else {
            assert!(!reads_headers, "{route} ({handler}) reads a header: {src}");
        }
    }

    // A label, a signature and a tag, in a header and in a body.
    let handle = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let label: String = handle.verifying_key().as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let header = format!("Ed25519 fingerprint={label} ts={} sig={} admit={}", crate::rule_tests::now(), "A".repeat(86), "B".repeat(43));
    let body = format!(r#"{{"fingerprint":"{label}","sig":"{}","admission":"{}"}}"#, "A".repeat(86), "B".repeat(43));
    for (route, _) in routes.iter().filter(|(r, _)| r != "/operator") {
        for method in ["GET", "POST"] {
            let bare = crate::rule_tests::http(&addr, method, route, None, b"").await;
            let carried = crate::rule_tests::http(&addr, method, route, Some(&header), body.as_bytes()).await;
            assert_eq!(bare.0, carried.0, "{method} {route} answered a label, a signature and a tag otherwise");
        }
    }
    let (nowhere, _) = crate::rule_tests::http(&addr, "GET", "/no-such-route", None, b"").await;
    for (method, path) in [("POST", "/push"), ("POST", "/presence"), ("GET", "/lookup/x")] {
        let (status, _) = crate::rule_tests::http(&addr, method, path, Some(&header), body.as_bytes()).await;
        assert_eq!((status, nowhere), (404, 404), "{method} {path} is a path the relay has no route for");
    }
}
