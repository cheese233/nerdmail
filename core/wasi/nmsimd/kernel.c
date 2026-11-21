/* kernel.c — the whole NerdMail SIMD algorithm, in C, compiled to wasm32.
 *
 * -----------------------------------------------------------------------
 * Why this file exists
 * -----------------------------------------------------------------------
 * P15/P16 put the AES-256-CTR and GHASH inner loops in hand-written WAT,
 * because `wasm_of_ocaml` compiles OCaml bytecode and cannot emit `v128`.
 * The WAT was correct, but it was a cipher written in an assembly-like
 * language: every gate, every shuffle, every per-block store had to be
 * justified by hand and reviewed by eye.  This file keeps exactly the same
 * arithmetic and moves it to C, compiled by clang:
 *
 *     clang --target=wasm32 -O3 -msimd128 -nostdlib \
 *           -Wl,--no-entry -Wl,--import-memory -Wl,--allow-undefined
 *
 * The result is a wasm module with real `v128` code (probe 16 measured 33
 * v128 instructions in a 732-byte kernel) that `wasm-merge` injects into the
 * `wasm_of_ocaml` artifact as an ordinary runtime module (scripts/probes/16,
 * 17 and scripts/build-nmsimd-kernel.sh).
 *
 * WHAT MOVED AND WHAT DID NOT.  This file owns the *kernels*: the 8-block
 * bitsliced AES-256 round function, the counter schedule, the slice <->
 * byte transposes, the GHASH multiply and the block loop.  OCaml still owns
 * everything it can express, and in particular the things that are
 * Coq-mirrored:
 *
 *   - the AES-256 key schedule (Nmcore.Aes.round_key) and the bitslicing of
 *     its 15 round keys into the canonical Käsper-Schwabe slice layout
 *     (Nmcore.Aes_bs.v128_round_keys).  They arrive here as one 1920-byte
 *     blob: 15 rounds x 8 slices x 16 bytes.  Nothing in this file derives a
 *     round key.
 *   - the J0 counter block (16 bytes, nonce || 00000001), the counter start
 *     value, the message length, the buffer offsets, the error paths and the
 *     choice of GHASH mode.
 *
 * WHAT STAYS IN WAT.  Anything that has to touch a WasmGC value.  OCaml
 * `bytes`/`string` are `(array (mut i8))` in the GC heap, not bytes in linear
 * memory, and only the WAT module in the same artifact can read them.  So the
 * `caml_nmbuf_blit_in` / `blit_out` / `fill` / `get8` / `set8` loops stay in
 * wasi/nmsimd/nmsimd.wat and stage bytes into this module's memory.  They are
 * the *only* loops left there, and they are interop plumbing, not crypto.
 *
 * THE MEMORY.  This module imports `env.memory` (--import-memory) and owns
 * it: `nm_arena_init` grows it and returns the base address of the new pages.
 * Address 0 is the start of linear memory, so an arena "offset" is a plain
 * pointer.  The WAT module imports the same `env.memory` and declares no
 * memory of its own; probe 17 shows the merged module has one memory instance
 * (two import entries that alias it), that the kernel's `memory.grow` is
 * visible to the WAT's `memory.size`, and that bytes written by each side are
 * read by the other.
 *
 * CONSTANT TIME.  The data path is a fixed boolean circuit: 115 gates per
 * S-box, 14 rounds, one 128-count loop per GHASH multiply.  Every loop bound
 * is public (round number, block count, the fixed 128 iterations), no array
 * is indexed by a key/plaintext/state-dependent value, and there is no branch
 * on a secret.  The only secret-dependent values are operands of `v128`
 * boolean and arithmetic instructions.  In particular `nm_ghash_agg4`
 * interleaves four chains but still performs the *table-free* multiply: the
 * aggregation changes the schedule, never the indexing.
 *
 * ABI.  Plain `i32` parameters: the runtime-module boundary (the
 * `(ref eq)` <-> i31 conversion) is in nmsimd.wat, not here.  There is no
 * libc (--nostdlib), no allocation, no data segment and no global state.
 */

#include <wasm_simd128.h>
#include "kernel_gen.h" /* GENERATED from NmGen.ghash_prog (docs/KERNELGEN.md) */

typedef unsigned u32;
typedef unsigned long long u64;

#define RH 0xE100000000000000ull /* GHASH reduction polynomial, high word */

/* Every arena access goes through an inttoptr of the offset.
 *
 * Do NOT write `((unsigned char *)0)[off]`: a GEP from a null-pointer constant
 * is UB, and clang 18 folds the byte-wise loops below to a constant zero when
 * you do (the partial GHASH block came back all zeros in the first P18 build).
 * `(unsigned char *)(u64)off` is a pointer whose value is the address, with no
 * null base for the optimiser to reason about - the same form probe 17 uses. */
static inline unsigned char *mem(u32 off) {
  return (unsigned char *)(u64)off;
}
static inline const unsigned char *cmem(u32 off) {
  return (const unsigned char *)(u64)off;
}

static inline v128_t vxor(v128_t a, v128_t b) { return wasm_v128_xor(a, b); }
static inline v128_t vand(v128_t a, v128_t b) { return wasm_v128_and(a, b); }
static inline v128_t vnot(v128_t a) { return wasm_v128_not(a); }

/* a v128 from its two 64-bit halves (lane 0 = the low half) */
static inline v128_t mk(u64 lo, u64 hi) {
  return wasm_i64x2_make((long long)lo, (long long)hi);
}
static inline u64 lane0(v128_t v) { return (u64)wasm_i64x2_extract_lane(v, 0); }
static inline u64 lane1(v128_t v) { return (u64)wasm_i64x2_extract_lane(v, 1); }

static inline v128_t load16(u32 off) {
  return wasm_v128_load((const void *)cmem(off));
}
static inline void store16(u32 off, v128_t v) {
  wasm_v128_store((void *)mem(off), v);
}

/* ------------------------------------------------------------------ */
/* The arena                                                          */
/* ------------------------------------------------------------------ */

/* nm_arena_init(pages) -> base of the pages just obtained, or -1.
 *
 * The base is the memory size *before* the grow, so the caller gets the
 * segment it paid for.  A later grow is not necessarily adjacent (the
 * runtime can grow memory in between, and Nmbuf tracks every segment for
 * that reason), so every call is a new segment. */
__attribute__((export_name("nm_arena_init")))
u32 nm_arena_init(u32 pages) {
  u32 base = (u32)__builtin_wasm_memory_size(0) * 65536u;
  if (__builtin_wasm_memory_grow(0, pages) == (u32)-1) return (u32)-1;
  return base;
}

/* ------------------------------------------------------------------ */
/* The 8x8 bit-matrix transpose (NmSimd.v §13)                        */
/* ------------------------------------------------------------------ */
/* Bit 8*i+j of the result is bit 8*j+i of the input, on both 64-bit lanes
 * at once.  It is an involution and is used in both directions.  The proved
 * statement is the permutation; the three-mask SWAR sequence is pinned by
 * the CTR vectors and the S-box sweep. */
static inline v128_t transpose8(v128_t v) {
  v128_t t;
  t = vand(vxor(v, wasm_u64x2_shr(v, 7)), wasm_i64x2_splat(0x00AA00AA00AA00AAull));
  v = vxor(vxor(v, t), wasm_i64x2_shl(t, 7));
  t = vand(vxor(v, wasm_u64x2_shr(v, 14)), wasm_i64x2_splat(0x0000CCCC0000CCCCull));
  v = vxor(vxor(v, t), wasm_i64x2_shl(t, 14));
  t = vand(vxor(v, wasm_u64x2_shr(v, 28)), wasm_i64x2_splat(0x00000000F0F0F0F0ull));
  return vxor(vxor(v, t), wasm_i64x2_shl(t, 28));
}

/* byte 15-i of the result is byte i of v (GHASH's big-endian convention) */
static inline v128_t reverse16(v128_t v) {
  return wasm_i8x16_shuffle(v, v, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3,
                            2, 1, 0);
}

/* ------------------------------------------------------------------ */
/* SubBytes: the 115-gate Boyar-Peralta AES S-box, ONE copy           */
/* ------------------------------------------------------------------ */
/* Source: J. Boyar and R. Peralta, "A depth-16 circuit for the AES S-box",
 * IACR ePrint 2011/332, in the gate order published there and transcribed in
 * lib/nmcore/aes_bs.ml (`sbox_planes`).  Slice b is bit b of the eight state
 * bytes, so network input x_j is slice 7-j and output s_j lands in slice 7-j;
 * that is the same MSB-first convention as the OCaml bitslice, and the wasm
 * test sweeps all 256 values through caml_nmsimd_abi_subword4 -> nm_subword4,
 * which pins the transcription to nmcore.Aes.sbox. */
/* The gate list below is a transcription of the same network the WAT carried
 * (and of aes_bs.ml's `sbox_planes`), so it uses the operator names the WAT
 * used: xor/and/not are the v128 boolean operations. */
#define xor(a, b) vxor((a), (b))
#define and(a, b) vand((a), (b))
#define not(a) vnot((a))

static void sbox(v128_t a[8]) {
  v128_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
  v128_t a4 = a[4], a5 = a[5], a6 = a[6], a7 = a[7];
  v128_t y1, y2, y3, y4, y5, y6, y7, y8, y9, y10, y11, y12, y13, y14, y15, y16, y17, y18, y19, y20, y21;
  v128_t t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12, t13, t14, t15, t16, t17, t18, t19, t20, t21, t22, t23, t24, t25, t26, t27, t28, t29, t30, t31, t32, t33, t34, t35, t36, t37, t38, t39, t40, t41, t42, t43, t44, t45, t46, t47, t48, t49, t50, t51, t52, t53, t54, t55, t56, t57, t58, t59, t60, t61, t62, t63, t64, t65, t66, t67;
  v128_t z0, z1, z2, z3, z4, z5, z6, z7, z8, z9, z10, z11, z12, z13, z14, z15, z16, z17;
  v128_t s0, s1, s2, s3, s4, s5, s6, s7;
y14 = xor(a4, a2);
  y13 = xor(a7, a1);
  y9 = xor(a7, a4);
  y8 = xor(a7, a2);
  t0 = xor(a6, a5);
  y1 = xor(t0, a0);
  y4 = xor(y1, a4);
  y12 = xor(y13, y14);
  y2 = xor(y1, a7);
  y5 = xor(y1, a1);
  y3 = xor(y5, y8);
  t1 = xor(a3, y12);
  y15 = xor(t1, a2);
  y20 = xor(t1, a6);
  y6 = xor(y15, a0);
  y10 = xor(y15, t0);
  y11 = xor(y20, y9);
  y7 = xor(a0, y11);
  y17 = xor(y10, y11);
  y19 = xor(y10, y8);
  y16 = xor(t0, y11);
  y21 = xor(y13, y16);
  y18 = xor(a7, y16);
  t2 = and(y12, y15);
  t3 = and(y3, y6);
  t4 = xor(t3, t2);
  t5 = and(y4, a0);
  t6 = xor(t5, t2);
  t7 = and(y13, y16);
  t8 = and(y5, y1);
  t9 = xor(t8, t7);
  t10 = and(y2, y7);
  t11 = xor(t10, t7);
  t12 = and(y9, y11);
  t13 = and(y14, y17);
  t14 = xor(t13, t12);
  t15 = and(y8, y10);
  t16 = xor(t15, t12);
  t17 = xor(t4, t14);
  t18 = xor(t6, t16);
  t19 = xor(t9, t14);
  t20 = xor(t11, t16);
  t21 = xor(t17, y20);
  t22 = xor(t18, y19);
  t23 = xor(t19, y21);
  t24 = xor(t20, y18);
  t25 = xor(t21, t22);
  t26 = and(t21, t23);
  t27 = xor(t24, t26);
  t28 = and(t25, t27);
  t29 = xor(t28, t22);
  t30 = xor(t23, t24);
  t31 = xor(t22, t26);
  t32 = and(t31, t30);
  t33 = xor(t32, t24);
  t34 = xor(t23, t33);
  t35 = xor(t27, t33);
  t36 = and(t24, t35);
  t37 = xor(t36, t34);
  t38 = xor(t27, t36);
  t39 = and(t29, t38);
  t40 = xor(t25, t39);
  t41 = xor(t40, t37);
  t42 = xor(t29, t33);
  t43 = xor(t29, t40);
  t44 = xor(t33, t37);
  t45 = xor(t42, t41);
  z0 = and(t44, y15);
  z1 = and(t37, y6);
  z2 = and(t33, a0);
  z3 = and(t43, y16);
  z4 = and(t40, y1);
  z5 = and(t29, y7);
  z6 = and(t42, y11);
  z7 = and(t45, y17);
  z8 = and(t41, y10);
  z9 = and(t44, y12);
  z10 = and(t37, y3);
  z11 = and(t33, y4);
  z12 = and(t43, y13);
  z13 = and(t40, y5);
  z14 = and(t29, y2);
  z15 = and(t42, y9);
  z16 = and(t45, y14);
  z17 = and(t41, y8);
  t46 = xor(z15, z16);
  t47 = xor(z10, z11);
  t48 = xor(z5, z13);
  t49 = xor(z9, z10);
  t50 = xor(z2, z12);
  t51 = xor(z2, z5);
  t52 = xor(z7, z8);
  t53 = xor(z0, z3);
  t54 = xor(z6, z7);
  t55 = xor(z16, z17);
  t56 = xor(z12, t48);
  t57 = xor(t50, t53);
  t58 = xor(z4, t46);
  t59 = xor(z3, t54);
  t60 = xor(t46, t57);
  t61 = xor(z14, t57);
  t62 = xor(t52, t58);
  t63 = xor(t49, t58);
  t64 = xor(z4, t59);
  t65 = xor(t61, t62);
  t66 = xor(z1, t63);
  s0 = xor(t59, t63);
  s6 = xor(t56, not(t62));
  s7 = xor(t48, not(t60));
  t67 = xor(t64, t65);
  s3 = xor(t53, t66);
  s4 = xor(t51, t66);
  s5 = xor(t47, t65);
  s1 = xor(t64, not(s3));
  s2 = xor(t55, not(t67));
  a[0] = s7; a[1] = s6; a[2] = s5; a[3] = s4;
  a[4] = s3; a[5] = s2; a[6] = s1; a[7] = s0;
}

/* ------------------------------------------------------------------ */
/* The 8-block AES-256 round function                                 */
/* ------------------------------------------------------------------ */
/* ShiftRows: byte 4*c+r <- byte 4*((c+r) mod 4)+r, one shuffle per slice. */
#define SHR(v) \
  wasm_i8x16_shuffle((v), (v), 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11)
/* MixColumns: the three per-column rotations, then the xor/xtime network. */
#define ROT1(v) \
  wasm_i8x16_shuffle((v), (v), 1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12)
#define ROT2(v) \
  wasm_i8x16_shuffle((v), (v), 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13)
#define ROT3(v) \
  wasm_i8x16_shuffle((v), (v), 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14)

/* st[0..8) holds the input slices and receives the ciphertext slices;
 * rk_off is the 1920-byte bitsliced round-key blob (15 x 8 x 16), which
 * stays in linear memory - each slice is one v128.load.  This is the whole
 * cipher: init key, 14 looped rounds (the last has no MixColumns). */
static void aes_batch(u32 rk_off, v128_t st[8]) {
  v128_t v[8];
  for (u32 b = 0; b < 8; b++) v[b] = vxor(st[b], load16(rk_off + 16u * b));
  for (u32 round = 1; round <= 14; round++) {
    sbox(v);
    for (u32 b = 0; b < 8; b++) v[b] = SHR(v[b]);
    if (round < 14) {
      v128_t t[8], u[8], w[8];
      for (u32 b = 0; b < 8; b++) {
        v128_t r0 = ROT1(v[b]), r1 = ROT2(v[b]), r2 = ROT3(v[b]);
        t[b] = vxor(v[b], vxor(vxor(r0, r1), r2));
        u[b] = vxor(v[b], r0);
      }
      /* xtime across the bit planes: w0=u7, w1=u0^u7, w2=u1, w3=u2^u7,
       * w4=u3^u7, w5=u4, w6=u5, w7=u6 (slices are bit planes, so there is
       * no per-byte carry). */
      w[0] = u[7];
      w[1] = vxor(u[0], u[7]);
      w[2] = u[1];
      w[3] = vxor(u[2], u[7]);
      w[4] = vxor(u[3], u[7]);
      w[5] = u[4];
      w[6] = u[5];
      w[7] = u[6];
      for (u32 b = 0; b < 8; b++) v[b] = vxor(vxor(v[b], t[b]), w[b]);
    }
    for (u32 b = 0; b < 8; b++)
      v[b] = vxor(v[b], load16(rk_off + 16u * (round * 8u + b)));
  }
  for (u32 b = 0; b < 8; b++) st[b] = v[b];
}

/* ------------------------------------------------------------------ */
/* Counter blocks: J0 for the 8 blocks of one group                   */
/* ------------------------------------------------------------------ */
/* The 12 constant bytes of J0 become a per-slice mask once per call: for
 * slice b and byte position k, 0xFF iff bit b of J0[k] is set (all 8 blocks
 * share it, so it is a whole byte). */
static void nonce_bases(const unsigned char *iv, v128_t bases[8]) {
  unsigned char mb[8][16];
  for (u32 b = 0; b < 8; b++)
    for (u32 k = 0; k < 16; k++) {
      unsigned char byte = k < 12 ? iv[k] : 0;
      mb[b][k] = (byte >> b) & 1 ? 0xFF : 0;
    }
  for (u32 b = 0; b < 8; b++) bases[b] = wasm_v128_load(mb[b]);
}

/* The counter bytes (12..15 of each block, big-endian) for counters c0..c0+7.
 * Two shuffles gather the 16 counter bytes into two v128 (lane 0 = byte 12,
 * lane 1 = byte 13, then 14/15) and one transpose8 each turns the
 * block-index bits into slice order; the masks land in slice bytes 12..15,
 * the positions J0 reserves for the counter. */
static void counter_group(const v128_t bases[8], u32 c0, v128_t st[8]) {
  v128_t cL = wasm_i32x4_add(wasm_i32x4_splat((int)c0),
                             wasm_i32x4_make(0, 1, 2, 3));
  v128_t cH = wasm_i32x4_add(wasm_i32x4_splat((int)c0),
                             wasm_i32x4_make(4, 5, 6, 7));
  v128_t p1 = wasm_i8x16_shuffle(cL, cH, 3, 7, 11, 15, 19, 23, 27, 31, 2, 6, 10,
                                 14, 18, 22, 26, 30);
  v128_t p2 = wasm_i8x16_shuffle(cL, cH, 1, 5, 9, 13, 17, 21, 25, 29, 0, 4, 8,
                                 12, 16, 20, 24, 28);
  v128_t t1 = transpose8(p1), t2 = transpose8(p2);
  u64 tl1 = lane0(t1), th1 = lane1(t1), tl2 = lane0(t2), th2 = lane1(t2);
  for (u32 b = 0; b < 8; b++) {
    u64 x = (((tl1 >> (8u * b)) & 0xFF) << 32) |
            (((th1 >> (8u * b)) & 0xFF) << 40) |
            (((tl2 >> (8u * b)) & 0xFF) << 48) |
            (((th2 >> (8u * b)) & 0xFF) << 56);
    st[b] = wasm_v128_or(bases[b], mk(0, x));
  }
}

/* ------------------------------------------------------------------ */
/* Ciphertext slices -> per-block bytes                               */
/* ------------------------------------------------------------------ */
/* The 24-shuffle byte transpose below is the inverse of the counter gather's
 * byte order: afterwards o[k] holds, in its low half, column k and, in its
 * high half, column k+1 of the 8x16 byte matrix.  Each column word then needs
 * the 8x8 *bit* transpose (the same SWAR identity), and a four-level
 * 2-source shuffle tree at 2, 4, 8 and 16 bytes reassembles the per-block
 * 16-byte registers. */
#define SH_LO(a, b) \
  wasm_i8x16_shuffle((a), (b), 0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23)
#define SH_HI(a, b) \
  wasm_i8x16_shuffle((a), (b), 8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31)
#define SH_W0(a, b) \
  wasm_i8x16_shuffle((a), (b), 0, 1, 16, 17, 2, 3, 18, 19, 4, 5, 20, 21, 6, 7, 22, 23)
#define SH_W1(a, b) \
  wasm_i8x16_shuffle((a), (b), 8, 9, 24, 25, 10, 11, 26, 27, 12, 13, 28, 29, 14, 15, 30, 31)
#define SH_D0(a, b) \
  wasm_i8x16_shuffle((a), (b), 0, 1, 2, 3, 16, 17, 18, 19, 4, 5, 6, 7, 20, 21, 22, 23)
#define SH_D1(a, b) \
  wasm_i8x16_shuffle((a), (b), 8, 9, 10, 11, 24, 25, 26, 27, 12, 13, 14, 15, 28, 29, 30, 31)

static void byte_transpose(const v128_t a[8], v128_t o[8]) {
  v128_t t[16];
  t[0] = SH_LO(a[0], a[1]); t[1] = SH_LO(a[2], a[3]);
  t[2] = SH_LO(a[4], a[5]); t[3] = SH_LO(a[6], a[7]);
  t[4] = SH_HI(a[0], a[1]); t[5] = SH_HI(a[2], a[3]);
  t[6] = SH_HI(a[4], a[5]); t[7] = SH_HI(a[6], a[7]);
  t[8] = SH_W0(t[0], t[1]); t[9] = SH_W1(t[0], t[1]);
  t[10] = SH_W0(t[2], t[3]); t[11] = SH_W1(t[2], t[3]);
  t[12] = SH_W0(t[4], t[5]); t[13] = SH_W1(t[4], t[5]);
  t[14] = SH_W0(t[6], t[7]); t[15] = SH_W1(t[6], t[7]);
  o[0] = SH_D0(t[8], t[10]); o[1] = SH_D1(t[8], t[10]);
  o[2] = SH_D0(t[9], t[11]); o[3] = SH_D1(t[9], t[11]);
  o[4] = SH_D0(t[12], t[14]); o[5] = SH_D1(t[12], t[14]);
  o[6] = SH_D0(t[13], t[15]); o[7] = SH_D1(t[13], t[15]);
}

static void slices_to_blocks(const v128_t st[8], v128_t out[8]) {
  v128_t u[8], z[8], w[8], x[8];
  byte_transpose(st, u);
  for (u32 i = 0; i < 8; i++) u[i] = transpose8(u[i]);
  for (u32 i = 0; i < 8; i++)
    u[i] = wasm_i8x16_shuffle(u[i], u[i], 0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13,
                              6, 14, 7, 15);
  for (u32 p = 0; p < 4; p++) {
    u32 q = 2u * p;
    z[q] = SH_W0(u[q], u[q + 1]);
    z[q + 1] = SH_W1(u[q], u[q + 1]);
  }
  x[0] = SH_D0(z[0], z[2]); x[1] = SH_D1(z[0], z[2]);
  x[2] = SH_D0(z[1], z[3]); x[3] = SH_D1(z[1], z[3]);
  x[4] = SH_D0(z[4], z[6]); x[5] = SH_D1(z[4], z[6]);
  x[6] = SH_D0(z[5], z[7]); x[7] = SH_D1(z[5], z[7]);
  for (u32 p = 0; p < 4; p++) {
    out[2u * p] = wasm_i8x16_shuffle(x[p], x[p + 4], 0, 1, 2, 3, 4, 5, 6, 7, 16,
                                     17, 18, 19, 20, 21, 22, 23);
    out[2u * p + 1] = wasm_i8x16_shuffle(x[p], x[p + 4], 8, 9, 10, 11, 12, 13, 14,
                                         15, 24, 25, 26, 27, 28, 29, 30, 31);
  }
}

/* Store one group of <= 8 blocks, XORing the source in.  A full block is one
 * v128.load, one xor and one v128.store; only a partial tail block (rem < 16
 * bytes) goes through the caller's 16-byte arena scratch.  `n` is the number
 * of bytes this group actually writes, so a tail never reads src past its
 * end and never writes dst past its end. */
static void store_blocks(v128_t st[8], u32 src_off, u32 dst_off, u32 n, u32 valid,
                         u32 scratch) {
  v128_t blk[8];
  slices_to_blocks(st, blk);
  for (u32 j = 0; j < valid; j++) {
    u32 p = 16u * j;
    if (p + 16u <= n) {
      store16(dst_off + p, vxor(load16(src_off + p), blk[j]));
    } else {
      u32 rem = n - p;
      store16(scratch, blk[j]);
      for (u32 k = 0; k < rem; k++)
        mem(dst_off + p + k)[0] =
            (unsigned char)(cmem(src_off + p + k)[0] ^ cmem(scratch + k)[0]);
    }
  }
}

/* ------------------------------------------------------------------ */
/* nm_ctr_xor: AES-256-CTR keystream XOR over the arena                */
/* ------------------------------------------------------------------ */
/* rk_off: 1920-byte bitsliced round keys; iv_off: the 16-byte J0 block
 * (bytes 12..15 are not read - the counter comes from `first`); src/dst:
 * `len` bytes, may be the same buffer (every byte is loaded before it is
 * stored); scratch_off: 16 arena bytes for a partial tail block; first: the
 * 32-bit GCM counter of the first block.  One call covers a whole contiguous
 * message: groups of 8 blocks, the last group writes only its whole blocks
 * plus the truncated tail. */
__attribute__((export_name("nm_ctr_xor")))
void nm_ctr_xor(u32 rk_off, u32 iv_off, u32 src_off, u32 dst_off, u32 scratch_off,
                u32 first, u32 len) {
  v128_t bases[8], st[8];
  nonce_bases(cmem(iv_off), bases);
  u32 blocks = (len + 15u) >> 4;
  for (u32 g = 0; g * 8u < blocks; g++) {
    u32 valid = blocks - 8u * g;
    if (valid > 8u) valid = 8u;
    counter_group(bases, first + 8u * g, st);
    aes_batch(rk_off, st);
    store_blocks(st, src_off + 128u * g, dst_off + 128u * g, len - 128u * g, valid,
                 scratch_off);
  }
}

/* ------------------------------------------------------------------ */
/* GHASH                                                              */
/* ------------------------------------------------------------------ */
/* Value convention: lane 1 = the high 64 bits (bytes 0..7), lane 0 = the low
 * 64 bits (bytes 8..15), i.e. the big-endian words of NIST SP 800-38D §6.3 in
 * the reflected representation. */

/* One 16-byte big-endian block at off + 16*blk, zero-padded past len.  A full
 * block is one v128.load + the reverse shuffle; only a partial tail block
 * reads byte by byte, and it never reads past `len`. */
static v128_t load_block(u32 off, u32 blk, u32 len) {
  u32 p = off + 16u * blk;
  u32 end = off + len;
  if (p + 16u <= end) return reverse16(load16(p));
  u64 hi = 0, lo = 0;
  for (u32 j = 0; j < 8; j++)
    hi = (hi << 8) | (p + j < end ? cmem(p + j)[0] : 0);
  for (u32 j = 8; j < 16; j++)
    lo = (lo << 8) | (p + j < end ? cmem(p + j)[0] : 0);
  return mk(lo, hi);
}

/* 16 bytes in GHASH order at off: lane 1 = bytes 0..7 big-endian. */
static void store_block(u32 off, v128_t z) { store16(off, reverse16(z)); }

/* The table-free 128-bit multiply: 128 fixed mask iterations, the multiplier
 * bits most significant first (high word's bit 63 down to 0, then the low
 * word's), and mulx as the reflected shift-and-fold.  No array is indexed by
 * anything secret. */
static v128_t gmul(v128_t x, v128_t y) {
#ifdef NM_GEN_GHASH
  /* P19: the multiply is generated from the Coq-proven program
   * NmGen.ghash_prog (NmGen.ghash_prog_correct), docs/KERNELGEN.md.  The
   * generated code is ~24% slower than the hand-written loop on the C SIMD
   * kernel, so the hand-written reference below stays the shipped default;
   * the gate builds -DNM_GEN_GHASH to run the identical vector set through
   * the generated path. */
  return nm_ghash_mul_gen(x, y);
#else
  v128_t z = wasm_i64x2_splat(0);
  v128_t v = y;
  u64 xh = lane1(x), xl = lane0(x);
  for (u32 i = 0; i < 64; i++) {
    u64 m = (u64)((long long)xh >> 63);
    z = vxor(z, vand(v, wasm_i64x2_splat((long long)m)));
    xh <<= 1;
    u64 vl = lane0(v), vh = lane1(v);
    u64 lsb = 0ull - (vl & 1ull);
    v = mk((vl >> 1) | (vh << 63), (vh >> 1) ^ (RH & lsb));
  }
  for (u32 i = 0; i < 64; i++) {
    u64 m = (u64)((long long)xl >> 63);
    z = vxor(z, vand(v, wasm_i64x2_splat((long long)m)));
    xl <<= 1;
    u64 vl = lane0(v), vh = lane1(v);
    u64 lsb = 0ull - (vl & 1ull);
    v = mk((vl >> 1) | (vh << 63), (vh >> 1) ^ (RH & lsb));
  }
  return z;
#endif
}

/* Four independent multiplies in one loop, so the four dependency chains are
 * interleaved instead of one chain stalling.  out[j] = x[j] * y[j]. */
static void gmul4(const v128_t x[4], const v128_t y[4], v128_t out[4]) {
  v128_t z[4], v[4];
  u64 xw[4][2];
  for (u32 j = 0; j < 4; j++) {
    z[j] = wasm_i64x2_splat(0);
    v[j] = y[j];
    xw[j][0] = lane1(x[j]);
    xw[j][1] = lane0(x[j]);
  }
  for (u32 h = 0; h < 2; h++)
    for (u32 i = 0; i < 64; i++)
      for (u32 j = 0; j < 4; j++) {
        u64 m = (u64)((long long)xw[j][h] >> 63);
        z[j] = vxor(z[j], vand(v[j], wasm_i64x2_splat((long long)m)));
        xw[j][h] <<= 1;
        u64 vl = lane0(v[j]), vh = lane1(v[j]);
        u64 lsb = 0ull - (vl & 1ull);
        v[j] = mk((vl >> 1) | (vh << 63), (vh >> 1) ^ (RH & lsb));
      }
  for (u32 j = 0; j < 4; j++) out[j] = z[j];
}

/* The four-block aggregation state.  Blocks are consumed in order across the
 * AAD and then the ciphertext (each buffer zero-padded on its own), so a
 * half-full group carries over from one buffer to the next - that is the
 * SP 800-38D order. */
typedef struct {
  v128_t h, h2, h3, h4;
  v128_t g[4];
  u32 n;
  v128_t z;
} ghash_state;

/* Z' = Z*H^4 ^ X1*H^4 ^ X2*H^3 ^ X3*H^2 ^ X4*H  (Horner over four blocks,
 * with the four multiplies sharing one loop). */
static void agg_flush(ghash_state *s) {
  v128_t x[4], y[4], o[4];
  x[0] = vxor(s->z, s->g[0]);
  x[1] = s->g[1];
  x[2] = s->g[2];
  x[3] = s->g[3];
  y[0] = s->h4;
  y[1] = s->h3;
  y[2] = s->h2;
  y[3] = s->h;
  gmul4(x, y, o);
  s->z = vxor(vxor(o[0], o[1]), vxor(o[2], o[3]));
  s->n = 0;
}

static void agg_feed(ghash_state *s, u32 off, u32 len) {
  u32 blocks = (len + 15u) / 16u;
  for (u32 k = 0; k < blocks; k++) {
    s->g[s->n++] = load_block(off, k, len);
    if (s->n == 4) agg_flush(s);
  }
}

static void agg_leftovers(ghash_state *s) {
  for (u32 k = 0; k < s->n; k++) s->z = gmul(vxor(s->z, s->g[k]), s->h);
  s->n = 0;
}

/* The previous (P15/P16) kernel: one block at a time, 128 iterations each.
 * Kept as the reference implementation of the same algebra. */
static v128_t ghash_strict(v128_t h, u32 aad_off, u32 aad_len, u32 ct_off,
                           u32 ct_len) {
  v128_t z = wasm_i64x2_splat(0);
  for (u32 pass = 0; pass < 2; pass++) {
    u32 off = pass ? ct_off : aad_off;
    u32 len = pass ? ct_len : aad_len;
    u32 blocks = (len + 15u) / 16u;
    for (u32 k = 0; k < blocks; k++)
      z = gmul(vxor(z, load_block(off, k, len)), h);
  }
  return z;
}

/* The four-block aggregated variant: identical output, one multiply loop per
 * four blocks.  It is the same table-free multiply, so it is still constant
 * time; only the *schedule* changes.  Opt-in until the vectors pass
 * (Nmsimd.ghash_agg4); the shipped default stays the strict chain. */
static v128_t ghash_agg4(v128_t h, u32 aad_off, u32 aad_len, u32 ct_off,
                         u32 ct_len) {
  ghash_state s;
  s.h = h;
  s.h2 = gmul(s.h, s.h);
  s.h3 = gmul(s.h2, s.h);
  s.h4 = gmul(s.h3, s.h);
  s.n = 0;
  s.z = wasm_i64x2_splat(0);
  agg_feed(&s, aad_off, aad_len);
  agg_feed(&s, ct_off, ct_len);
  agg_leftovers(&s);
  return s.z;
}

/* nm_ghash(h, aad, aad_len, ct, ct_len, out, mode) -> void.
 * mode 0 = nm_ghash_strict (default), mode 1 = nm_ghash_agg4. */
__attribute__((export_name("nm_ghash")))
void nm_ghash(u32 h_off, u32 aad_off, u32 aad_len, u32 ct_off, u32 ct_len,
              u32 out_off, u32 mode) {
  v128_t h = load_block(h_off, 0, 16);
  v128_t z = mode == 1 ? ghash_agg4(h, aad_off, aad_len, ct_off, ct_len)
                       : ghash_strict(h, aad_off, aad_len, ct_off, ct_len);
  /* the length block: len(aad)*8 in the high half, len(ct)*8 in the low half */
  z = gmul(vxor(z, mk((u64)ct_len * 8ull, (u64)aad_len * 8ull)), h);
  store_block(out_off, z);
}

/* ------------------------------------------------------------------ */
/* The S-box oracle used by the ABI-shape selftest                     */
/* ------------------------------------------------------------------ */
/* Four bytes at once: the eight plane vectors carry bit p of each of the four
 * bytes in bit positions 0..3, the network runs once, and the planes are
 * folded back (byte j = bits j of the eight output planes).  This is the
 * S-box oracle the wasm test sweeps over all 256 values; it exists so that
 * caml_nmsimd_abi_subword4 can be glue instead of a second copy of the
 * circuit. */
static u32 plane_of(u32 w, u32 p) {
  return ((w >> p) & 1u) | (((w >> (8u + p)) & 1u) << 1) |
         (((w >> (16u + p)) & 1u) << 2) | (((w >> (24u + p)) & 1u) << 3);
}

__attribute__((export_name("nm_subword4")))
u32 nm_subword4(u32 w) {
  v128_t a[8];
  for (u32 p = 0; p < 8; p++) a[p] = wasm_i64x2_splat((long long)plane_of(w, p));
  sbox(a);
  u32 res = 0;
  for (u32 j = 0; j < 4; j++)
    for (u32 p = 0; p < 8; p++)
      res |= ((u32)(lane0(a[p]) >> j) & 1u) << (8u * j + p);
  return res;
}