;; Probe 15 — does whole-program wasm-opt (inlining + heap2local) collapse
;; "boxed SIMD value" code into raw v128 operations?
;;
;; Model of the proposed design: every v128 operation is its own tiny exported
;; function taking/returning a (ref eq) that is a `(struct (field (mut v128)))`.
;; `chain` calls `$xor` N times on boxed values.  If the passes work, every
;; struct.new and every call disappears and the loop is pure v128 SSA.
(module
  (type $reg (struct (field (mut v128))))

  (func $mk (export "mk") (param $x i64) (result (ref eq))
    (struct.new $reg (i64x2.splat (local.get $x))))

  ;; one v128 operation per call, boxed in/boxed out
  (func $xor (export "xor") (param $a (ref eq)) (param $b (ref eq)) (result (ref eq))
    (struct.new $reg
      (v128.xor
        (struct.get $reg 0 (ref.cast (ref $reg) (local.get $a)))
        (struct.get $reg 0 (ref.cast (ref $reg) (local.get $b))))))

  (func $and_ (export "and_") (param $a (ref eq)) (param $b (ref eq)) (result (ref eq))
    (struct.new $reg
      (v128.and
        (struct.get $reg 0 (ref.cast (ref $reg) (local.get $a)))
        (struct.get $reg 0 (ref.cast (ref $reg) (local.get $b))))))

  ;; a chain of N boxed operations, all locals (nothing escapes)
  (func (export "chain") (param $n i32) (result i64)
    (local $i i32) (local $a (ref eq)) (local $b (ref eq))
    (local.set $a (call $mk (i64.const 5)))
    (local.set $b (call $mk (i64.const 3)))
    (block $done
      (loop $l
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $a (call $xor (local.get $a) (local.get $b)))
        (local.set $a (call $and_ (local.get $a) (local.get $b)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $l)))
    (i64x2.extract_lane 0
      (struct.get $reg 0 (ref.cast (ref $reg) (local.get $a)))))
)