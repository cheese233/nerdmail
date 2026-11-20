;; Probe 15b — which property blocks Heap2Local?
;; (a) callee params typed (ref $reg), immutable field   -> no ref.cast anywhere
;; (b) callee params typed (ref $reg), mutable field
;; (c) callee params typed (ref eq),  immutable field    -> cast present
(module
  (type $reg (struct (field (mut v128))))

  (func $mk (export "mk") (param $x i64) (result (ref $reg))
    (struct.new $reg (i64x2.splat (local.get $x))))

  (func $xor (export "xor") (param $a (ref $reg)) (param $b (ref $reg)) (result (ref $reg))
    (struct.new $reg
      (v128.xor (struct.get $reg 0 (local.get $a))
                (struct.get $reg 0 (local.get $b)))))

  (func (export "chain") (param $n i32) (result i64)
    (local $i i32) (local $a (ref $reg)) (local $b (ref $reg))
    (local.set $a (call $mk (i64.const 5)))
    (local.set $b (call $mk (i64.const 3)))
    (block $done
      (loop $l
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $a (call $xor (local.get $a) (local.get $b)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $l)))
    (i64x2.extract_lane 0 (struct.get $reg 0 (local.get $a)))))