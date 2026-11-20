(module
  (type $reg (struct (field v128)))
  (func $mk (export "mk") (param $x i64) (result (ref eq))
    (struct.new $reg (i64x2.splat (local.get $x))))
  (func $xor (export "xor") (param $a (ref eq)) (param $b (ref eq)) (result (ref eq))
    (struct.new $reg
      (v128.xor (struct.get $reg 0 (ref.cast (ref $reg) (local.get $a)))
                (struct.get $reg 0 (ref.cast (ref $reg) (local.get $b))))))
  (func (export "chain") (param $n i32) (result i64)
    (local $i i32) (local $a (ref eq)) (local $b (ref eq))
    (local.set $a (call $mk (i64.const 5)))
    (local.set $b (call $mk (i64.const 3)))
    (block $done (loop $l
      (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
      (local.set $a (call $xor (local.get $a) (local.get $b)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (i64x2.extract_lane 0 (struct.get $reg 0 (ref.cast (ref $reg) (local.get $a))))))