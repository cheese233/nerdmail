;; alcotest_stub.wat — test-only stub for alcotest's terminal-size primitive.
;;
;; `alcotest/terminal.ml` declares
;;   external get_dimensions : unit -> dimensions option
;;     = "ocaml_alcotest_get_terminal_dimensions"
;; and salsa ships a JavaScript implementation of it.  The WASI wasm backend has
;; no JavaScript, so linking an alcotest program for wasmtime leaves that one
;; import undefined ("unknown import:
;; env::ocaml_alcotest_get_terminal_dimensions").  This module supplies it and
;; answers `None`, which alcotest treats as "stdout is not a terminal": plain
;; output, no cursor queries.
;;
;; It exists only for scripts/check-nmsimd-v128.sh, which links
;; test/unit/test_nmsimd.bc against wasi/nmsimd/nmsimd.wat + this file to run the
;; whole 12-group selftest on the v128 backend.  It is never part of an artifact.
(module
  (func (export "ocaml_alcotest_get_terminal_dimensions")
        (param $unit (ref eq)) (result (ref eq))
    ;; None
    (ref.i31 (i32.const 0)))

  ;; alcotest redirects each test's stdout/stderr through these two JavaScript
  ;; primitives; the WASI backend has no channel-redirect primitive, so they
  ;; are no-ops (test output goes straight to stdout, which is what the gate
  ;; reads).
  (func (export "alcotest_before_test")
        (param $output (ref eq)) (param $stdout (ref eq)) (param $stderr (ref eq))
        (result (ref eq))
    (ref.i31 (i32.const 0)))

  (func (export "alcotest_after_test")
        (param $stdout (ref eq)) (param $stderr (ref eq)) (result (ref eq))
    (ref.i31 (i32.const 0))))