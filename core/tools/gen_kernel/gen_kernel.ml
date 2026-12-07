(* gen_kernel: print the Coq-proven GHASH multiply program as straight-line C.

   The program comes from [NmGen.ghash_prog], which [NmGen.ghash_prog_correct]
   proves equal to the polynomial spec [NmGen.ghash_spec].  Each IR operation
   is printed as the [wasm_simd128.h] intrinsic it models (a handful of
   composite helpers for the 128-bit shifts and the two mask broadcasts).  See
   docs/KERNELGEN.md for the op -> intrinsic -> wasm instruction table and for
   the honest "what is proved vs trusted" boundary. *)

let die fmt = Printf.ksprintf (fun s -> prerr_endline ("gen_kernel: " ^ s); exit 1) fmt

(* A Vec128 is 128 bits, little-endian bit order: bit i is bit (i mod 8) of
   byte (i / 8).  The two 64-bit lanes are (lo, hi). *)
let u64_of_bits (bits : bool list) : int64 =
  let lo = ref 0L and hi = ref 0L in
  List.iteri
    (fun i b ->
      if b then
        if i < 64 then lo := Int64.logor !lo (Int64.shift_left 1L i)
        else hi := Int64.logor !hi (Int64.shift_left 1L (i - 64)))
    bits;
  (* We return a pair packed as (lo,hi) through a tuple in the caller; here we
     only support the single-lane constants the generated kernel uses. *)
  Int64.logor !lo !hi

let lo_of_bits bits =
  let lo = ref 0L in
  List.iteri (fun i b -> if b && i < 64 then lo := Int64.logor !lo (Int64.shift_left 1L i)) bits;
  !lo

let hi_of_bits bits =
  let hi = ref 0L in
  List.iteri (fun i b -> if b && i >= 64 then hi := Int64.logor !hi (Int64.shift_left 1L (i - 64))) bits;
  !hi

let imm_const (bits : bool list) : string =
  Printf.sprintf "wasm_i64x2_make((long long)0x%LxULL, (long long)0x%LxULL)"
    (lo_of_bits bits) (hi_of_bits bits)

let reg n = "r" ^ string_of_int n

let comma = String.concat ", "

let expr (o : NmGen.op) (srcs : int list) : string =
  match (o, srcs) with
  | NmGen.Oxor, [ a; b ] -> Printf.sprintf "wasm_v128_xor(%s, %s)" (reg a) (reg b)
  | NmGen.Oand, [ a; b ] -> Printf.sprintf "wasm_v128_and(%s, %s)" (reg a) (reg b)
  | NmGen.Oor, [ a; b ] -> Printf.sprintf "wasm_v128_or(%s, %s)" (reg a) (reg b)
  | NmGen.Oandnot, [ a; b ] -> Printf.sprintf "wasm_v128_andnot(%s, %s)" (reg a) (reg b)
  | NmGen.Onot, [ a ] -> Printf.sprintf "wasm_v128_not(%s)" (reg a)
  | NmGen.Oshl 1, [ a ] -> Printf.sprintf "nm_gen_shl1(%s)" (reg a)
  | NmGen.Oshr 1, [ a ] -> Printf.sprintf "nm_gen_shr1(%s)" (reg a)
  | NmGen.Oshl k, _ | NmGen.Oshr k, _ ->
      die "the generator only lowers 128-bit shifts by 1 (got %d)" k
  | NmGen.Oshl64 k, [ a ] -> Printf.sprintf "wasm_i64x2_shl(%s, %d)" (reg a) k
  | NmGen.Oshr64 k, [ a ] -> Printf.sprintf "wasm_u64x2_shr(%s, %d)" (reg a) k
  | NmGen.Oshl64 _, _ | NmGen.Oshr64 _, _ ->
      die "per-lane 64-bit shift expects exactly one source"
  | NmGen.Oshl32 k, [ a ] -> Printf.sprintf "wasm_i32x4_shl(%s, %d)" (reg a) k
  | NmGen.Oshr32 k, [ a ] -> Printf.sprintf "wasm_u32x4_shr(%s, %d)" (reg a) k
  | NmGen.Oshl32 _, _ | NmGen.Oshr32 _, _ ->
      die "per-lane 32-bit shift expects exactly one source"
  | NmGen.Osplat64, [ a ] ->
      Printf.sprintf "wasm_i64x2_splat(wasm_i64x2_extract_lane(%s, 0))" (reg a)
  | NmGen.Osplat32, [ a ] ->
      Printf.sprintf "wasm_i32x4_splat(wasm_i32x4_extract_lane(%s, 0))" (reg a)
  | NmGen.Oadd64, [ a; b ] -> Printf.sprintf "wasm_i64x2_add(%s, %s)" (reg a) (reg b)
  | NmGen.Oadd32, [ a; b ] -> Printf.sprintf "wasm_i32x4_add(%s, %s)" (reg a) (reg b)
  | NmGen.Ocmpeq64, [ a; b ] -> Printf.sprintf "wasm_i64x2_eq(%s, %s)" (reg a) (reg b)
  | NmGen.Oshuffle perm, [ a; b ] ->
      Printf.sprintf "wasm_i8x16_shuffle(%s, %s, %s)" (reg a) (reg b)
        (comma (List.map string_of_int perm))
  | NmGen.Oextract n, [ a ] ->
      Printf.sprintf "wasm_i64x2_splat(wasm_i64x2_extract_lane(%s, %d))" (reg a) n
  | NmGen.Oinsert n, [ x; v ] ->
      Printf.sprintf "wasm_i64x2_replace_lane(%s, %d, wasm_i64x2_extract_lane(%s, 0))"
        (reg v) n (reg x)
  | NmGen.Oload off, _ ->
      Printf.sprintf "wasm_v128_load((const void *)(nm_u64)0x%xULL)" off
  | NmGen.Oload_rel (0, disp), _ ->
      Printf.sprintf "wasm_v128_load((const void *)(nm_u64)(nm_base + %du))" disp
  | NmGen.Oload_rel (stride, disp), _ ->
      Printf.sprintf "wasm_v128_load((const void *)(nm_u64)(nm_base + %du + %du * (unsigned)nm_i))"
        disp stride
  | NmGen.Osignmask, [ a ] -> Printf.sprintf "nm_gen_signmask(%s)" (reg a)
  | NmGen.Olowmask, [ a ] -> Printf.sprintf "nm_gen_lowmask(%s)" (reg a)
  | NmGen.Omulx, [ a ] -> Printf.sprintf "nm_gen_mulx(%s)" (reg a)
  | NmGen.Oimm v, _ -> imm_const v
  | _ -> die "unexpected operation/arity while printing"

let max_reg_prog p =
  let rec go p m =
    match p with
    | NmGen.Coq_pnil -> m
    | NmGen.Coq_pcons (NmGen.IA (d, _, srcs), rest) ->
        go rest (List.fold_left (fun m r -> max m r) (max m d) srcs)
    | NmGen.Coq_pcons (NmGen.IStore (_, r), rest) -> go rest (max m r)
    | NmGen.Coq_prepeat (_, body) -> go body m
    | NmGen.Coq_pseq (p1, p2) -> go p2 (go p1 m)
    | NmGen.Coq_pfor (_, _, body) -> go body m
  in
  go p 0

(* print a program (straight-line, Repeat, Seq, For) *)
let rec emit_prog buf indent p =
  let pad = String.make indent ' ' in
  match p with
  | NmGen.Coq_pnil -> ()
  | NmGen.Coq_pcons (NmGen.IA (d, o, srcs), rest) ->
      Buffer.add_string buf (Printf.sprintf "%s%s = %s;\n" pad (reg d) (expr o srcs));
      emit_prog buf indent rest
  | NmGen.Coq_pcons (NmGen.IStore (off, r), rest) ->
      Buffer.add_string buf
        (Printf.sprintf "%swasm_v128_store((void *)(nm_u64)0x%xULL, %s);\n" pad off (reg r));
      emit_prog buf indent rest
  | NmGen.Coq_prepeat (n, body) ->
      Buffer.add_string buf (Printf.sprintf "%sfor (int nm_it = 0; nm_it < %d; ++nm_it) {\n" pad n);
      emit_prog buf (indent + 2) body;
      Buffer.add_string buf (Printf.sprintf "%s}\n" pad)
  | NmGen.Coq_pseq (p1, p2) ->
      emit_prog buf indent p1;
      emit_prog buf indent p2
  | NmGen.Coq_pfor (start, count, body) ->
      Buffer.add_string buf
        (Printf.sprintf "%sfor (int nm_i = %d; nm_i < %d; ++nm_i) {\n" pad start (start + count));
      emit_prog buf (indent + 2) body;
      Buffer.add_string buf (Printf.sprintf "%s}\n" pad)

let emit_instrs = emit_prog

let emit (p : NmGen.prog) : string =
  let buf = Buffer.create 4096 in
  Buffer.add_string buf
    "/* kernel_gen.h -- GENERATED by tools/gen_kernel from NmGen.ghash_prog.\n\
    \ * Do not edit: run `bash scripts/gen-kernel.sh` to regenerate.\n\
    \ *\n\
    \ * This is the GHASH multiply, generated from the Coq program whose\n\
    \ * interpretation NmGen.ghash_prog_correct proves equal to the polynomial\n\
    \ * spec NmGen.ghash_spec (docs/KERNELGEN.md).  Only clang's lowering of\n\
    \ * these wasm_simd128.h intrinsics to v128.* is trusted.\n\
    \ */\n";
  Buffer.add_string buf "#ifndef NM_KERNEL_GEN_H\n#define NM_KERNEL_GEN_H\n\n";
  Buffer.add_string buf "#include <wasm_simd128.h>\n\n";
  Buffer.add_string buf "typedef unsigned long long nm_u64;\n\n";
  (* composite ops: the lowering the model fixes, printed once *)
  Buffer.add_string buf
    "/* 128-bit logical right shift by one (model: v_shr_v 1). */\n\
     static inline v128_t nm_gen_shr1(v128_t v) {\n\
    \  v128_t t = wasm_u64x2_shr(v, 1);\n\
    \  nm_u64 c = (nm_u64)wasm_i64x2_extract_lane(v, 1) << 63;\n\
    \  return wasm_i64x2_replace_lane(t, 0,\n\
    \      (long long)((nm_u64)wasm_i64x2_extract_lane(t, 0) | c));\n\
     }\n\n";
  Buffer.add_string buf
    "/* 128-bit logical left shift by one (model: v_shl_v 1). */\n\
     static inline v128_t nm_gen_shl1(v128_t v) {\n\
    \  v128_t t = wasm_i64x2_shl(v, 1);\n\
    \  nm_u64 c = (nm_u64)wasm_i64x2_extract_lane(v, 0) >> 63;\n\
    \  return wasm_i64x2_replace_lane(t, 1,\n\
    \      (long long)((nm_u64)wasm_i64x2_extract_lane(t, 1) | c));\n\
     }\n\n";
  Buffer.add_string buf
    "/* broadcast bit 127 (model: v_signmask). */\n\
     static inline v128_t nm_gen_signmask(v128_t v) {\n\
    \  return wasm_i64x2_splat((long long)\n\
    \      (0 - ((nm_u64)wasm_i64x2_extract_lane(v, 1) >> 63)));\n\
     }\n\n";
  Buffer.add_string buf
    "/* broadcast bit 0 (model: v_lowmask). */\n\
     static inline v128_t nm_gen_lowmask(v128_t v) {\n\
    \  return wasm_i64x2_splat((long long)\n\
    \      (0 - ((nm_u64)wasm_i64x2_extract_lane(v, 0) & 1)));\n\
     }\n\n";
  Buffer.add_string buf
    "/* multiply by x in the reflected GHASH field (model: v_mulx). */\n\
     static inline v128_t nm_gen_mulx(v128_t v) {\n\
    \  const v128_t R = wasm_i64x2_make(0, (long long)0xE100000000000000ULL);\n\
    \  return wasm_v128_xor(nm_gen_shr1(v), wasm_v128_and(R, nm_gen_lowmask(v)));\n\
     }\n\n";
  let maxr = max_reg_prog p in
  Buffer.add_string buf
    (Printf.sprintf
       "/* nm_ghash_mul_gen(a, b): the GHASH field product a * b (registers:\n\
       \   0 = Z accumulator, 1 = V running value, 2 = X bit walker). */\n\
        static inline v128_t nm_ghash_mul_gen(v128_t a, v128_t b) {\n");
  (* declare registers *)
  for i = 0 to maxr do
    if i = 1 then Buffer.add_string buf "  v128_t r1 = b;\n"
    else if i = 2 then Buffer.add_string buf "  v128_t r2 = a;\n"
    else Buffer.add_string buf (Printf.sprintf "  v128_t r%d = wasm_i64x2_splat(0);\n" i)
  done;
  (match p with
   | NmGen.Coq_prepeat (n, body) ->
       Buffer.add_string buf (Printf.sprintf "  for (int nm_it = 0; nm_it < %d; ++nm_it) {\n" n);
       emit_instrs buf 4 body;
       Buffer.add_string buf "  }\n"
   | _ ->
       Buffer.add_string buf "  {\n";
       emit_instrs buf 4 p;
       Buffer.add_string buf "  }\n");
  Buffer.add_string buf "  return r0;\n}\n\n";
  (* --- the AES S-box (NmGen.sbox_prog, proved in NmSbox.v) ------------- *)
  Buffer.add_string buf
    "/* nm_gen_sbox(a[8]): the 115-gate Boyar-Peralta AES S-box network.\n\
    \   Generated from NmGen.sbox_prog, whose interpretation NmSbox.sbox_prog_\n\
    \   correct proves equals the AES S-box permutation (independent algebraic\n\
    \   spec: GF(2^8) inverse + affine map).  a[0..7] are the eight bit-planes\n\
    \   (bit p of each byte); the output planes are written back to a[0..7]. */\n";
  let sp = NmGen.sbox_prog in
  let maxs = max_reg_prog sp in
  Buffer.add_string buf "static inline void nm_gen_sbox(v128_t a[8]) {\n";
  for i = 0 to maxs do
    if i < 8 then
      Buffer.add_string buf (Printf.sprintf "  v128_t r%d = a[%d];\n" i i)
    else
      Buffer.add_string buf (Printf.sprintf "  v128_t r%d = wasm_i64x2_splat(0);\n" i)
  done;
  emit_instrs buf 2 sp;
  for i = 0 to 7 do
    Buffer.add_string buf (Printf.sprintf "  a[%d] = r%d;\n" i i)
  done;
  Buffer.add_string buf "}\n\n";
  (* --- the v128 byte reversal (NmGen.reverse16_prog, proved in NmRev.v) --- *)
  Buffer.add_string buf
    "/* nm_gen_reverse16(v): byte i <-> byte 15-i (GHASH big-endian order).\n\
    \   Generated from NmGen.reverse16_prog, whose interpretation\n\
    \   NmRev.reverse16_prog_correct proves equals the index-arithmetic spec\n\
    \   [v_byte_reverse] (byte i of the result is byte 15-i of the input). */\n";
  let rp = NmGen.reverse16_prog in
  let maxv = max_reg_prog rp in
  Buffer.add_string buf "static inline v128_t nm_gen_reverse16(v128_t v) {\n";
  Buffer.add_string buf "  v128_t r0 = v;\n";
  for i = 1 to maxv do
    Buffer.add_string buf
      (Printf.sprintf "  v128_t r%d = wasm_i64x2_splat(0);\n" i)
  done;
  emit_instrs buf 2 rp;
  Buffer.add_string buf "  return r0;\n}\n\n";
  (* --- the 8x8 bit transpose (NmGen.transpose8_prog, proved in NmTp8.v) --- *)
  Buffer.add_string buf
    "/* nm_gen_transpose8(v): bit 8i+j of each 64-bit lane becomes bit 8j+i\n\
    \   (the three-stage SWAR butterfly).  Generated from\n\
    \   NmGen.transpose8_prog, whose interpretation\n\
    \   NmTp8.transpose8_prog_correct proves equals the two-lane permutation\n\
    \   v_tp8x2 (NmSimd.v_transpose8 on each 64-bit lane). */\n";
  let tp = NmGen.transpose8_prog in
  let maxt = max_reg_prog tp in
  Buffer.add_string buf "static inline v128_t nm_gen_transpose8(v128_t v) {\n";
  Buffer.add_string buf "  v128_t r0 = v;\n";
  for i = 1 to maxt do
    Buffer.add_string buf
      (Printf.sprintf "  v128_t r%d = wasm_i64x2_splat(0);\n" i)
  done;
  emit_instrs buf 2 tp;
  Buffer.add_string buf "  return r0;\n}\n\n";
  (* --- byte_transpose + reassemble_blocks + slices_to_blocks (NmS2b.v) --- *)
  Buffer.add_string buf
    "/* nm_gen_byte_transpose(a[8], o[8]): 24-shuffle byte transpose.\n\
    \   Generated from NmGen.byte_transpose_prog (NmS2b.byte_transpose_prog_correct). */\n";
  let btp = NmGen.byte_transpose_prog in
  let maxbt = max_reg_prog btp in
  Buffer.add_string buf "static inline void nm_gen_byte_transpose(const v128_t a[8], v128_t o[8]) {\n";
  for i = 0 to maxbt do
    if i < 8 then Buffer.add_string buf (Printf.sprintf "  v128_t r%d = a[%d];\n" i i)
    else Buffer.add_string buf (Printf.sprintf "  v128_t r%d = wasm_i64x2_splat(0);\n" i)
  done;
  emit_prog buf 2 btp;
  for i = 0 to 7 do
    Buffer.add_string buf (Printf.sprintf "  o[%d] = r%d;\n" i i)
  done;
  Buffer.add_string buf "}\n\n";
  Buffer.add_string buf
    "/* nm_gen_reassemble_blocks(u[8], out[8]): 32-shuffle block reassembly.\n\
    \   Generated from NmGen.reassemble_blocks_prog (NmS2b.reassemble_blocks_prog_correct). */\n";
  let rbp = NmGen.reassemble_blocks_prog in
  let maxrb = max_reg_prog rbp in
  Buffer.add_string buf "static inline void nm_gen_reassemble_blocks(const v128_t u[8], v128_t out[8]) {\n";
  for i = 0 to maxrb do
    if i < 8 then Buffer.add_string buf (Printf.sprintf "  v128_t r%d = u[%d];\n" i i)
    else Buffer.add_string buf (Printf.sprintf "  v128_t r%d = wasm_i64x2_splat(0);\n" i)
  done;
  emit_prog buf 2 rbp;
  for i = 0 to 7 do
    Buffer.add_string buf (Printf.sprintf "  out[%d] = r%d;\n" i i)
  done;
  Buffer.add_string buf "}\n\n";
  Buffer.add_string buf
    "/* nm_gen_slices_to_blocks(st[8], out[8]): end-to-end un-bitslicing.\n\
    \   Proved by NmS2b.slices_to_blocks_correct. */\n\
     static inline void nm_gen_slices_to_blocks(const v128_t st[8], v128_t out[8]) {\n\
    \  v128_t u[8];\n\
    \  nm_gen_byte_transpose(st, u);\n\
    \  for (int i = 0; i < 8; ++i) u[i] = nm_gen_transpose8(u[i]);\n\
    \  nm_gen_reassemble_blocks(u, out);\n\
     }\n\n";
  (* --- AES-256 8-block batch (NmGen.aes_batch_prog, proved in NmAes.v) --- *)
  Buffer.add_string buf
    "/* nm_gen_aes_batch(rk_off, st[8]): 14-round bitsliced AES-256 over 8 blocks.\n\
    \   Generated from NmGen.aes_batch_prog (NmAes.aes_batch_prog_correct). */\n";
  let ap = NmGen.aes_batch_prog in
  let maxa = max_reg_prog ap in
  Buffer.add_string buf "static inline void nm_gen_aes_batch(unsigned nm_base, v128_t st[8]) {\n";
  for i = 0 to maxa do
    if i < 8 then Buffer.add_string buf (Printf.sprintf "  v128_t r%d = st[%d];\n" i i)
    else Buffer.add_string buf (Printf.sprintf "  v128_t r%d = wasm_i64x2_splat(0);\n" i)
  done;
  emit_prog buf 2 ap;
  for i = 0 to 7 do
    Buffer.add_string buf (Printf.sprintf "  st[%d] = r%d;\n" i i)
  done;
  Buffer.add_string buf "}\n\n";
  (* --- counter_group (NmGen.counter_group_prog, proved in NmCtr.v) --- *)
  Buffer.add_string buf
    "/* nm_gen_counter_group(bases[8], c0, st[8]): 8 bitsliced GCM counter blocks.\n\
    \   Generated from NmGen.counter_group_prog (NmCtr.counter_group_prog_correct). */\n";
  let cp = NmGen.counter_group_prog in
  let maxc = max_reg_prog cp in
  Buffer.add_string buf
    "static inline void nm_gen_counter_group(const v128_t bases[8], unsigned c0, v128_t st[8]) {\n";
  for i = 0 to maxc do
    if i < 8 then Buffer.add_string buf (Printf.sprintf "  v128_t r%d = bases[%d];\n" i i)
    else if i = 8 then Buffer.add_string buf "  v128_t r8 = wasm_i32x4_splat((int)c0);\n"
    else Buffer.add_string buf (Printf.sprintf "  v128_t r%d = wasm_i64x2_splat(0);\n" i)
  done;
  emit_prog buf 2 cp;
  for i = 0 to 7 do
    Buffer.add_string buf (Printf.sprintf "  st[%d] = r%d;\n" i i)
  done;
  Buffer.add_string buf "}\n\n";
  (* --- gmul4 (NmGen.gmul4_prog, proved in NmGmul4.v) --- *)
  Buffer.add_string buf
    "/* nm_gen_gmul4(x[4], y[4], out[4]): 4-way interleaved GHASH multiply.\n\
    \   Generated from NmGen.gmul4_prog (NmGmul4.gmul4_prog_correct). */\n";
  let g4p = NmGen.gmul4_prog in
  let maxg4 = max_reg_prog g4p in
  Buffer.add_string buf
    "static inline void nm_gen_gmul4(const v128_t x[4], const v128_t y[4], v128_t out[4]) {\n";
  for i = 0 to maxg4 do
    if i = 1 then Buffer.add_string buf "  v128_t r1 = y[0];\n"
    else if i = 2 then Buffer.add_string buf "  v128_t r2 = x[0];\n"
    else if i = 6 then Buffer.add_string buf "  v128_t r6 = y[1];\n"
    else if i = 7 then Buffer.add_string buf "  v128_t r7 = x[1];\n"
    else if i = 11 then Buffer.add_string buf "  v128_t r11 = y[2];\n"
    else if i = 12 then Buffer.add_string buf "  v128_t r12 = x[2];\n"
    else if i = 16 then Buffer.add_string buf "  v128_t r16 = y[3];\n"
    else if i = 17 then Buffer.add_string buf "  v128_t r17 = x[3];\n"
    else Buffer.add_string buf (Printf.sprintf "  v128_t r%d = wasm_i64x2_splat(0);\n" i)
  done;
  emit_prog buf 2 g4p;
  Buffer.add_string buf "  out[0] = r0;\n  out[1] = r5;\n  out[2] = r10;\n  out[3] = r15;\n}\n\n";
  (* --- ChaCha20 20-round block (NmGen.chacha20_block_prog, proved in NmChaCha.v) --- *)
  Buffer.add_string buf
    "/* nm_gen_chacha20_block(init[4], out[4]): 20-round RFC 8439 ChaCha20 block.\n\
    \   Generated from NmGen.chacha20_block_prog (NmChaCha.chacha20_block_prog_correct). */\n";
  let ccp = NmGen.chacha20_block_prog in
  let maxcc = max_reg_prog ccp in
  Buffer.add_string buf
    "static inline void nm_gen_chacha20_block(const v128_t init[4], v128_t out[4]) {\n";
  for i = 0 to maxcc do
    if i < 4 then Buffer.add_string buf (Printf.sprintf "  v128_t r%d = init[%d];\n" i i)
    else if i < 8 then Buffer.add_string buf (Printf.sprintf "  v128_t r%d = init[%d];\n" i (i - 4))
    else Buffer.add_string buf (Printf.sprintf "  v128_t r%d = wasm_i64x2_splat(0);\n" i)
  done;
  emit_prog buf 2 ccp;
  for i = 0 to 3 do
    Buffer.add_string buf (Printf.sprintf "  out[%d] = r%d;\n" i i)
  done;
  Buffer.add_string buf "}\n\n";
  Buffer.add_string buf "#endif /* NM_KERNEL_GEN_H */\n";
  Buffer.contents buf

let () =
  if Array.length Sys.argv < 2 then die "usage: gen_kernel <output.h>";
  let out = Sys.argv.(1) in
  let s = emit NmGen.ghash_prog in
  let oc = open_out out in
  output_string oc s;
  close_out oc;
  Printf.printf "gen_kernel: wrote %s (%d bytes)\n" out (String.length s)

