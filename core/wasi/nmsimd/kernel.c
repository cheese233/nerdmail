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
#include "kernel_gen.h" /* GENERATED from Coq (NmGen, docs/KERNELGEN.md) */

typedef unsigned u32;
typedef unsigned long long u64;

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

/* a v128 from its two 64-bit halves (lane 0 = the low half) */
static inline v128_t mk(u64 lo, u64 hi) {
  return wasm_i64x2_make((long long)lo, (long long)hi);
}
static inline u64 lane0(v128_t v) { return (u64)wasm_i64x2_extract_lane(v, 0); }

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
/* The 8x8 bit-matrix transpose (NmSimd.v §13): GENERATED             */
/* ------------------------------------------------------------------ */
/* Bit 8*i+j of the result is bit 8*j+i of the input, on both 64-bit lanes
 * at once.  GENERATED: nm_gen_transpose8() from NmGen.transpose8_prog, proved
 * equal to the two-lane permutation NmTp8.v_tp8x2 (NmSimd.v_transpose8 on each
 * lane) by NmTp8.transpose8_prog_correct, and called directly by the generated
 * nm_gen_slices_to_blocks() and nm_gen_counter_group(). */

/* byte 15-i of the result is byte i of v (GHASH's big-endian convention).
 * GENERATED: nm_gen_reverse16() from NmGen.reverse16_prog, proved equal to the
 * index-arithmetic spec NmRev.v_byte_reverse (docs/KERNELGEN.md).  The
 * hand-written shuffle is deleted. */

/* ------------------------------------------------------------------ */
/* SubBytes: GENERATED, not hand-written                              */
/* ------------------------------------------------------------------ */
/* Source: J. Boyar and R. Peralta, "A depth-16 circuit for the AES S-box",
 * IACR ePrint 2011/332, transcribed in lib/nmcore/aes_bs.ml (`sbox_planes`).
 * The gate network itself is no longer written in this file: it is the Coq
 * program NmGen.sbox_prog, proved equal to the AES S-box permutation by
 * NmSbox.sbox_prog_correct and printed into kernel_gen.h as nm_gen_sbox()
 * by tools/gen_kernel (docs/KERNELGEN.md). */

/* ------------------------------------------------------------------ */
/* The 8-block AES-256 round function: GENERATED, not hand-written    */
/* ------------------------------------------------------------------ */
/* GENERATED: nm_gen_aes_batch() from NmGen.aes_batch_prog (14 rounds of
 * SubBytes + ShiftRows + MixColumns + AddRoundKey over 8 parallel blocks),
 * proved equal to FIPS 197 AES-256 by NmAes.aes_batch_prog_correct
 * (docs/KERNELGEN.md).  The hand-written ShiftRows/MixColumns/round loop
 * is deleted. */
static void aes_batch(u32 rk_off, v128_t st[8]) {
  nm_gen_aes_batch(rk_off, st);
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

/* GENERATED: nm_gen_counter_group() from NmGen.counter_group_prog, proved
 * equal to the 8-block GCM counter schedule by NmCtr.counter_group_prog_correct
 * (docs/KERNELGEN.md).  The hand-written counter gather is deleted. */
static void counter_group(const v128_t bases[8], u32 c0, v128_t st[8]) {
  nm_gen_counter_group(bases, c0, st);
}

/* ------------------------------------------------------------------ */
/* Ciphertext slices -> per-block bytes: GENERATED, not hand-written  */
/* ------------------------------------------------------------------ */
/* GENERATED: nm_gen_slices_to_blocks() composes nm_gen_byte_transpose,
 * 8x nm_gen_transpose8, and nm_gen_reassemble_blocks, proved end-to-end by
 * NmS2b.slices_to_blocks_correct (docs/KERNELGEN.md).  The hand-written
 * 24-shuffle byte_transpose and 4-level shuffle tree are deleted. */
static void slices_to_blocks(const v128_t st[8], v128_t out[8]) {
  nm_gen_slices_to_blocks(st, out);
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
  if (p + 16u <= end) return nm_gen_reverse16(load16(p));
  u64 hi = 0, lo = 0;
  for (u32 j = 0; j < 8; j++)
    hi = (hi << 8) | (p + j < end ? cmem(p + j)[0] : 0);
  for (u32 j = 8; j < 16; j++)
    lo = (lo << 8) | (p + j < end ? cmem(p + j)[0] : 0);
  return mk(lo, hi);
}

/* 16 bytes in GHASH order at off: lane 1 = bytes 0..7 big-endian. */
static void store_block(u32 off, v128_t z) { store16(off, nm_gen_reverse16(z)); }

/* The table-free 128-bit multiply.  It is no longer written here: it is the
 * Coq program NmGen.ghash_prog (128 fixed mask iterations, the multiplier bits
 * most significant first, mulx as the reflected shift-and-fold, no
 * secret-indexed array), proved equal to the independent polynomial spec
 * NmGen.ghash_spec by NmGen.ghash_prog_correct and emitted as
 * nm_ghash_mul_gen(). */
static v128_t gmul(v128_t x, v128_t y) {
  /* GENERATED: the 128-iteration table-free multiply is the Coq program
   * NmGen.ghash_prog, proved equal to the independent polynomial spec
   * NmGen.ghash_spec by NmGen.ghash_prog_correct, and printed into
   * kernel_gen.h as nm_ghash_mul_gen (docs/KERNELGEN.md).  The hand-written
   * loop is deleted; the generated multiply is the shipped default.  It is a
   * little slower than the deleted hand-written loop; docs/KERNELGEN.md §8
   * records the measured numbers honestly (no hand-written fast path is kept). */
  return nm_ghash_mul_gen(x, y);
}

/* Four independent multiplies in one loop: GENERATED, not hand-written.
 * Generated from NmGen.gmul4_prog, proved equal to four independent
 * NmGen.ghash_spec products by NmGmul4.gmul4_prog_correct (docs/KERNELGEN.md).
 * The hand-written 4-way loop is deleted. */
static void gmul4(const v128_t x[4], const v128_t y[4], v128_t out[4]) {
  nm_gen_gmul4(x, y, out);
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
  nm_gen_sbox(a);
  u32 res = 0;
  for (u32 j = 0; j < 4; j++)
    for (u32 p = 0; p < 8; p++)
      res |= ((u32)(lane0(a[p]) >> j) & 1u) << (8u * j + p);
  return res;
}

/* ------------------------------------------------------------------ */
/* ChaCha20-CTR XOR (RFC 8439 §2.4): block function GENERATED          */
/* ------------------------------------------------------------------ */
/* The 20-round ChaCha20 block function is nm_gen_chacha20_block() from
 * NmGen.chacha20_block_prog, proved equal to the RFC 8439 scalar spec by
 * NmChaCha.chacha20_block_prog_correct.  Only linear-memory I/O plumbing and
 * the outer block counter loop live here. */
static inline u32 load_le32(const unsigned char *p) {
  return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

__attribute__((export_name("nm_chacha20_xor")))
void nm_chacha20_xor(u32 key_off, u32 nonce_off, u32 counter,
                     u32 src_off, u32 dst_off, u32 len) {
  const unsigned char *np = cmem(nonce_off);
  v128_t init[4];
  init[0] = wasm_i32x4_make(0x61707865, 0x3320646e, 0x79622d32, 0x6b206574);
  init[1] = load16(key_off);
  init[2] = load16(key_off + 16u);
  init[3] = wasm_i32x4_make((int)counter, (int)load_le32(np),
                            (int)load_le32(np + 4u), (int)load_le32(np + 8u));
  u32 pos = 0u;
  v128_t out[4];
  while (pos + 64u <= len) {
    nm_gen_chacha20_block(init, out);
    store16(dst_off + pos,       vxor(load16(src_off + pos),       out[0]));
    store16(dst_off + pos + 16u, vxor(load16(src_off + pos + 16u), out[1]));
    store16(dst_off + pos + 32u, vxor(load16(src_off + pos + 32u), out[2]));
    store16(dst_off + pos + 48u, vxor(load16(src_off + pos + 48u), out[3]));
    pos += 64u;
    counter += 1u;
    init[3] = wasm_i32x4_replace_lane(init[3], 0, (int)counter);
  }
  u32 rem = len - pos;
  if (rem > 0u) {
    nm_gen_chacha20_block(init, out);
    unsigned char ks[64];
    wasm_v128_store(ks,      out[0]);
    wasm_v128_store(ks + 16, out[1]);
    wasm_v128_store(ks + 32, out[2]);
    wasm_v128_store(ks + 48, out[3]);
    const unsigned char *sp = cmem(src_off + pos);
    unsigned char *dp = mem(dst_off + pos);
    for (u32 i = 0u; i < rem; i++) dp[i] = sp[i] ^ ks[i];
  }
}