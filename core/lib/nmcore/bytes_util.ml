(* Byte-string helpers shared by the primitives.

   Everything here is pure OCaml over `string` / `Bytes.t`; nothing needs Unix,
   Bigarray or a C stub, so the module also compiles under wasm_of_ocaml.

   **Constant-time intent.** `equal_ct` is the comparison used for MAC tags,
   hashes and any other secret-derived value.  It accumulates the XOR of every
   byte pair into an integer and only compares the accumulator at the end, so
   there is no data-dependent branch and no early exit inside the loop.  The
   *length* of the inputs is treated as public (an attacker who can vary the
   length of a MAC tag already knows it), and an unequal length returns
   `false` immediately; callers must compare same-length values (32-byte
   hashes, 16-byte tags, ...).  `zeroize` overwrites a `Bytes.t` in place;
   OCaml strings are immutable and cannot be scrubbed, which is why secret
   material should live in `Bytes.t` at the ABI boundary (phase P10). *)

let hex_digits = "0123456789abcdef"

let hex_encode s =
  let n = String.length s in
  let out = Bytes.create (2 * n) in
  for i = 0 to n - 1 do
    let v = Char.code (String.unsafe_get s i) in
    Bytes.unsafe_set out (2 * i) (String.unsafe_get hex_digits (v lsr 4));
    Bytes.unsafe_set out ((2 * i) + 1) (String.unsafe_get hex_digits (v land 0xF))
  done;
  Bytes.unsafe_to_string out

let hex_value c =
  match c with
  | '0' .. '9' -> Char.code c - Char.code '0'
  | 'a' .. 'f' -> Char.code c - Char.code 'a' + 10
  | 'A' .. 'F' -> Char.code c - Char.code 'A' + 10
  | _ -> -1

(** Strict lowercase-or-uppercase hex decoding.  An odd length or a non-hex
    character is `Error `Hex`; the error never echoes the input. *)
let hex_decode s =
  let n = String.length s in
  if n land 1 <> 0 then Error `Hex
  else
    let out = Bytes.create (n / 2) in
    let rec loop i =
      if i = n then Ok (Bytes.unsafe_to_string out)
      else
        let hi = hex_value (String.unsafe_get s i) in
        let lo = hex_value (String.unsafe_get s (i + 1)) in
        if hi < 0 || lo < 0 then Error `Hex
        else begin
          Bytes.unsafe_set out (i / 2) (Char.chr ((hi lsl 4) lor lo));
          loop (i + 2)
        end
    in
    loop 0

(* Big-endian integer encodings.  `u32_be` takes an `int` that must be in
   [0, 2^32); `u64_be` takes an `Int64.t` interpreted as unsigned. *)
let u32_be v =
  (* [0xFFFFFFFF] does not fit a 32-bit OCaml [int] (wasm): the literal wraps
     to -1 there, which made every call raise on the wasm build.  Compare
     through Int64 so the bound is correct on both word sizes. *)
  if v < 0 || Int64.compare (Int64.of_int v) 0xFFFFFFFFL > 0 then
    invalid_arg "Bytes_util.u32_be: out of range";
  String.init 4 (fun i -> Char.chr ((v lsr ((3 - i) * 8)) land 0xFF))

let u32_be_at s off =
  if off < 0 || off + 4 > String.length s then
    invalid_arg "Bytes_util.u32_be_at: out of bounds";
  let b i = Char.code (String.unsafe_get s (off + i)) in
  (b 0 lsl 24) lor (b 1 lsl 16) lor (b 2 lsl 8) lor b 3

let u64_be v =
  String.init 8 (fun i ->
      Char.chr (Int64.to_int (Int64.logand (Int64.shift_right_logical v ((7 - i) * 8)) 0xFFL)))

let u64_be_at s off =
  if off < 0 || off + 8 > String.length s then
    invalid_arg "Bytes_util.u64_be_at: out of bounds";
  let acc = ref 0L in
  for i = 0 to 7 do
    acc := Int64.logor (Int64.shift_left !acc 8) (Int64.of_int (Char.code (String.unsafe_get s (off + i))))
  done;
  !acc

(** Total length of a byte string; kept for symmetry with `substring`. *)
let length = String.length

(** Substring with explicit bounds checking: `Error `Bounds` instead of an
    exception, so a malformed wire field cannot abort the caller. *)
let substring s ~pos ~len =
  if pos < 0 || len < 0 || pos > String.length s - len then Error `Bounds
  else Ok (String.sub s pos len)

(** Constant-time equality (see the module comment). *)
let equal_ct a b =
  let la = String.length a and lb = String.length b in
  if la <> lb then false
  else begin
    let acc = ref 0 in
    for i = 0 to la - 1 do
      acc := !acc lor (Char.code (String.unsafe_get a i) lxor Char.code (String.unsafe_get b i))
    done;
    !acc = 0
  end

(** XOR of two equal-length byte strings. *)
let xor a b =
  let la = String.length a and lb = String.length b in
  if la <> lb then invalid_arg "Bytes_util.xor: different lengths";
  Bytes.init la (fun i ->
      Char.chr (Char.code (String.unsafe_get a i) lxor Char.code (String.unsafe_get b i)))
  |> Bytes.unsafe_to_string

(** Overwrite a mutable byte buffer with zeros.  `Bytes.fill` is not secret
    dependent, so it cannot leak through timing; the compiler is still free to
    elide it, which is why this is best-effort hygiene, not a guarantee. *)
let zeroize (b : Bytes.t) = Bytes.fill b 0 (Bytes.length b) '\000'

(** `s ^ one_byte b`, the `s || b` shape §3.7's PRF needs. *)
let append_byte s b = s ^ String.make 1 b

(** `0x00`-padded or truncated right extension to `n` bytes (used by key
    schedule code that needs a fixed-size input). *)
let pad_right n s =
  if String.length s >= n then String.sub s 0 n
  else s ^ String.make (n - String.length s) '\000'