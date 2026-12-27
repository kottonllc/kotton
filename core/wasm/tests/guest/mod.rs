// SPDX-License-Identifier: AGPL-3.0-or-later
//! Apps for the tests: core modules in the text format, made components of the contract's
//! own worlds by the encoder the app kits use.
//!
//! The worlds are read from `wit/kotton-app.wit`, so an app here is held to the contract
//! as an app of anyone's is. The encoder keeps an import the module has and drops the
//! rest, so a component imports exactly the functions its module names.

use wit_component::{dummy_module, embed_component_metadata, ComponentEncoder, StringEncoding};
use wit_parser::{LiftLowerAbi, ManglingAndAbi, Resolve, WorldId};

fn world(name: &str) -> (Resolve, WorldId) {
    let mut resolve = Resolve::default();
    let package = resolve
        .push_str("kotton-app.wit", include_str!("../../wit/kotton-app.wit"))
        .unwrap();
    let world = resolve.select_world(&[package], Some(name)).unwrap();
    (resolve, world)
}

fn encode(mut module: Vec<u8>, resolve: &Resolve, world: WorldId) -> Vec<u8> {
    embed_component_metadata(&mut module, resolve, world, StringEncoding::UTF8).unwrap();
    ComponentEncoder::default()
        .module(&module)
        .unwrap()
        .validate(true)
        .encode()
        .unwrap()
}

/// An app that imports every function `name`'s world has, and traps when called.
pub fn whole_world(name: &str) -> Vec<u8> {
    let (resolve, world) = world(name);
    let module = dummy_module(&resolve, world, ManglingAndAbi::Legacy(LiftLowerAbi::Sync));
    encode(module, &resolve, world)
}

/// [`whole_world`] of `app` as the contract was before `files` had `added`.
#[allow(dead_code)] // `sandbox/tests.rs` builds this file too, and asks it of the linker.
pub fn whole_app_without(added: &[&str]) -> Vec<u8> {
    let (mut resolve, world) = world("app");
    let (_, files) = resolve
        .interfaces
        .iter_mut()
        .find(|(_, interface)| interface.name.as_deref() == Some("files"))
        .unwrap();
    for name in added {
        let method = format!("[method]directory.{name}");
        let removed = files.functions.shift_remove(&method).or_else(|| files.functions.shift_remove(*name));
        assert!(removed.is_some(), "{name}");
    }
    let module = dummy_module(&resolve, world, ManglingAndAbi::Legacy(LiftLowerAbi::Sync));
    encode(module, &resolve, world)
}

/// An app that tells the test what it was handed, by committing patches.
///
/// - Launched, it commits `launched`. With launch arguments it runs `extra` on that word and
///   then answers `err("no")`.
/// - On an input event it commits two bytes on the event's surface: which of its surfaces
///   that is, and which case of `input-event` it was.
/// - A message is committed as it came, unless it is one of these. `loop` never returns.
///   `grow` takes memory until it is refused, then commits how many pages it has, as four
///   little-endian bytes. Any other beginning with `!` is what `extra` makes of it.
///
/// `imports` and `extra` are text put into the module: more imports, and the body of
/// `(func $extra (param $ptr i32) (param $len i32))`. `$say` commits bytes on the first
/// surface, and `$ret` is 16 bytes a call can answer into.
pub fn app(imports: &str, extra: &str) -> Vec<u8> {
    let (resolve, world) = world("desk");
    app_of(&resolve, world, imports, extra)
}

/// [`app`], with a standard error besides: `$stderr` is a stream on it once `$open` is
/// called, and `$complain` writes at most 4096 bytes to it, answering into its third value.
#[allow(dead_code)] // `sandbox/tests.rs` builds this file too, and has no stream to read.
pub fn app_with_stderr(extra: &str) -> Vec<u8> {
    let (mut resolve, _) = world("desk");
    let text = r#"
        package test:stderr;
        world app { include kotton:app/desk; import wasi:cli/stderr@0.2.12; }
        package wasi:cli@0.2.12 {
          interface stderr { use wasi:io/streams@0.2.12.{output-stream}; get-stderr: func() -> output-stream; }
        }
        package wasi:io@0.2.12 {
          interface error { resource error; }
          interface streams {
            use error.{error};
            variant stream-error { last-operation-failed(error), closed }
            resource output-stream {
              blocking-write-and-flush: func(contents: list<u8>) -> result<_, stream-error>;
            }
          }
        }"#;
    let package = resolve.push_str("stderr.wit", text).unwrap();
    let world = resolve.select_world(&[package], Some("app")).unwrap();
    let imports = r#"
  (import "wasi:cli/stderr@0.2.12" "get-stderr" (func $get-stderr (result i32)))
  (import "wasi:io/streams@0.2.12" "[method]output-stream.blocking-write-and-flush" (func $write (param i32 i32 i32 i32)))
  (global $stderr (mut i32) (i32.const 0))
  (func $open (global.set $stderr (call $get-stderr)))
  (func $complain (param $ptr i32) (param $len i32) (param $into i32)
    (call $write (global.get $stderr) (local.get $ptr) (local.get $len) (local.get $into)))"#;
    app_of(&resolve, world, imports, extra)
}

/// [`app`] with no `extra`, that runs `on_input` at each input event once it has committed. In it
/// `$surface` is let go, and the event's fields are the function's own.
#[allow(dead_code)] // Not every test that builds this file sends its app an event.
pub fn app_on_input(imports: &str, on_input: &str) -> Vec<u8> {
    let (resolve, world) = world("desk");
    app_that(&resolve, world, imports, "", on_input)
}

fn app_of(resolve: &Resolve, world: WorldId, imports: &str, extra: &str) -> Vec<u8> {
    app_that(resolve, world, imports, extra, "")
}

fn app_that(resolve: &Resolve, world: WorldId, imports: &str, extra: &str, on_input: &str) -> Vec<u8> {
    let module = format!(
        r#"(module
  (import "kotton:app/surface" "[method]surface.commit" (func $commit (param i32 i32 i32 i32)))
  (import "kotton:app/surface" "[method]surface.ordinal" (func $ordinal (param i32) (result i32)))
  (import "kotton:app/surface" "[resource-drop]surface" (func $let-go (param i32)))
  {imports}
  (memory (export "memory") 2)
  (data (i32.const 64) "launched")
  (data (i32.const 80) "no")
  (global $first (mut i32) (i32.const 0))
  (global $free (mut i32) (i32.const 4096))
  (global $ret i32 (i32.const 32))
  (global $answer i32 (i32.const 16))

  (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
    (local $at i32)
    (local.set $at (i32.and (i32.add (global.get $free) (i32.const 7)) (i32.const -8)))
    (global.set $free (i32.add (local.get $at) (local.get 3)))
    (local.get $at))

  (func $say (param $ptr i32) (param $len i32)
    (call $commit (global.get $first) (local.get $ptr) (local.get $len) (i32.const 48)))

  (func $ok (result i32)
    (i32.store8 (global.get $answer) (i32.const 0))
    (global.get $answer))

  (func (export "on-launch") (param $surface i32) (param $args i32) (param $count i32) (result i32)
    (global.set $first (local.get $surface))
    (call $say (i32.const 64) (i32.const 8))
    (if (result i32) (local.get $count)
      (then
        (call $extra (i32.const 64) (i32.const 8))
        (i32.store8 (global.get $answer) (i32.const 1))
        (i32.store offset=4 (global.get $answer) (i32.const 80))
        (i32.store offset=8 (global.get $answer) (i32.const 2))
        (global.get $answer))
      (else (call $ok))))

  (func (export "on-input")
    (param $surface i32) (param $case i32) (param i64 i32 i32 i32 i32 i32 i32 i32 i32 i32)
    (i32.store8 (i32.const 0) (call $ordinal (local.get $surface)))
    (i32.store8 (i32.const 1) (local.get $case))
    (call $commit (local.get $surface) (i32.const 0) (i32.const 2) (i32.const 48))
    (call $let-go (local.get $surface))
    {on_input})

  (func (export "on-message") (param $ptr i32) (param $len i32) (result i32)
    (local $word i32)
    (if (i32.eq (local.get $len) (i32.const 4))
      (then (local.set $word (i32.load align=1 (local.get $ptr)))))
    (if (i32.eq (local.get $word) (i32.const 0x706f6f6c)) ;; "loop"
      (then (loop (br 0))))
    (if (i32.eq (local.get $word) (i32.const 0x776f7267)) ;; "grow"
      (then
        (block $refused
          (loop $more
            (br_if $refused (i32.eq (memory.grow (i32.const 1)) (i32.const -1)))
            (br $more)))
        (i32.store (i32.const 0) (memory.size))
        (call $say (i32.const 0) (i32.const 4))
        (return (call $ok))))
    (if (i32.eq (i32.load8_u (local.get $ptr)) (i32.const 33)) ;; "!"
      (then (call $extra (local.get $ptr) (local.get $len)))
      (else (call $say (local.get $ptr) (local.get $len))))
    (call $ok))

  (func $extra (param $ptr i32) (param $len i32)
    {extra})

  (func (export "on-surface-error") (param $ptr i32) (param $len i32)
    (call $say (local.get $ptr) (local.get $len)))

  (func (export "on-terminate") (result i32) (call $ok)))"#
    );
    encode(wat::parse_str(module).unwrap(), resolve, world)
}
