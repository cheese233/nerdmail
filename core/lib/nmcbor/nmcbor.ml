(* Deterministic CBOR (RFC 8949 §4.2.1) for the NerdMail Crypto Core v3.

   This is the *only* CBOR implementation in the tree. `nmcore` uses it for the
   §3.2 / §3.7 domain-separation labels and `nmproto` uses it for every wire
   object, so encoder and decoder must agree byte-for-byte with the core
   deterministic encoding.

   Scope (deliberately small):

   - definite lengths only (no indefinite-length strings / arrays / maps);
   - shortest-form integer heads only (`0x1800` and `0x190018` are rejected);
   - map keys sorted by the bytewise lexicographic order of their encoded
     bytes, a shorter key sorting first when it is a prefix of a longer one;
   - no tags (major type 6), no floats (major type 7 with ai = 25/26/27), no
     simple values other than false / true / null;
   - text strings must be valid UTF-8 (validated on both sides);
   - duplicate map keys, non-canonical map key order and trailing bytes are
     rejected on decode;
   - a decode-side nesting limit (default 16) and input size limit
     (default 16 MiB, configurable).

   Integers are `int`: decode accepts exactly the values the platform's `int`
   can represent (`max_int`, i.e. |v| < 2^62 here and |v| < 2^30 on
   wasm_of_ocaml's 31-bit wasm32), so a value that decodes on one platform has
   the same meaning on the other.  On wasm32 a 4- or 8-byte head above
   `max_int` is `Int_out_of_range`, not a silently wrapped value; the 4-byte
   head is assembled in Int64 precisely so the 31-bit case cannot overflow.
   Encode raises `Invalid_argument` for a value that cannot be represented
   canonically (out-of-range integer, invalid UTF-8, duplicate map keys);
   decode returns a `result`.

   The decoder's error value never carries input bytes: error messages are
   fixed strings, so a malformed object cannot leak plaintext through an
   exception or a log line. *)

(** The CBOR data model. `Map` is an association list; the encoder sorts it,
    the decoder returns it in canonical (sorted) order. *)
type t =
  | Null
  | Bool of bool
  | Int of int
  | Bytes of string
  | Text of string
  | Array of t list
  | Map of (t * t) list

type error =
  | Truncated
  | Trailing_bytes
  | Too_large
  | Too_deep
  | Indefinite_length
  | Non_minimal
  | Unsupported
  | Duplicate_key
  | Unsorted_keys
  | Invalid_utf8
  | Int_out_of_range
  | Not_a_map

let error_to_string = function
  | Truncated -> "truncated input"
  | Trailing_bytes -> "trailing bytes after the top-level item"
  | Too_large -> "input exceeds the size limit"
  | Too_deep -> "nesting exceeds the depth limit"
  | Indefinite_length -> "indefinite-length item"
  | Non_minimal -> "non-minimal integer or length encoding"
  | Unsupported -> "unsupported CBOR item (tag, float, extended simple value)"
  | Duplicate_key -> "duplicate map key"
  | Unsorted_keys -> "map keys are not in canonical order"
  | Invalid_utf8 -> "text string is not valid UTF-8"
  | Int_out_of_range -> "integer outside the supported |v| < 2^62 range"
  | Not_a_map -> "value is not a map"

let default_max_bytes = 16 * 1024 * 1024
let default_max_depth = 16

(* |v| < 2^62 keeps every accepted value inside a 63-bit OCaml integer, which
   is also what the wasm32 target provides.  2^62 itself is not representable
   as an OCaml `int` (max_int = 2^62 - 1), so the bound lives in Int64 and
   every int is converted exactly. *)
let int_limit = Int64.shift_left 1L 62

let int_ok v =
  let v = Int64.of_int v in
  Int64.compare v (Int64.neg int_limit) > 0 && Int64.compare v int_limit < 0

(* ------------------------------------------------------------------ *)
(* UTF-8 validation                                                    *)
(* ------------------------------------------------------------------ *)

(* RFC 3629 UTF-8: reject overlong forms, UTF-16 surrogates and code points
   above U+10FFFF.  Used on decode (invalid text is an error) and on encode
   (refuse to emit a text string that a strict peer would reject). *)
let is_valid_utf8 s =
  let n = String.length s in
  let b i = Char.code (String.unsafe_get s i) in
  let cont i = i < n && b i land 0xC0 = 0x80 in
  let rec loop i =
    if i >= n then true
    else
      let b0 = b i in
      if b0 < 0x80 then loop (i + 1)
      else if b0 < 0xC2 then false (* continuation byte or overlong 2-byte *)
      else if b0 < 0xE0 then cont (i + 1) && loop (i + 2)
      else if b0 < 0xF0 then
        (* 3-byte: E0 requires A0..BF (no overlong), ED requires 80..9F (no
           surrogate); everything else accepts 80..BF. *)
        let ok1 =
          if i + 1 >= n then false
          else
            let b1 = b (i + 1) in
            if b0 = 0xE0 then b1 >= 0xA0 && b1 <= 0xBF
            else if b0 = 0xED then b1 >= 0x80 && b1 <= 0x9F
            else b1 >= 0x80 && b1 <= 0xBF
        in
        ok1 && cont (i + 2) && loop (i + 3)
      else if b0 < 0xF5 then
        (* 4-byte: F0 requires 90..BF, F4 requires 80..8F (<= U+10FFFF). *)
        let ok1 =
          if i + 1 >= n then false
          else
            let b1 = b (i + 1) in
            if b0 = 0xF0 then b1 >= 0x90 && b1 <= 0xBF
            else if b0 = 0xF4 then b1 >= 0x80 && b1 <= 0x8F
            else b1 >= 0x80 && b1 <= 0xBF
        in
        ok1 && cont (i + 2) && cont (i + 3) && loop (i + 4)
      else false
  in
  loop 0

(* ------------------------------------------------------------------ *)
(* Encoding                                                            *)
(* ------------------------------------------------------------------ *)

let add_byte buf v = Buffer.add_char buf (Char.chr (v land 0xFF))

let add_be buf bytes v =
  let v = Int64.of_int v in
  for i = bytes - 1 downto 0 do
    add_byte buf (Int64.to_int (Int64.logand (Int64.shift_right_logical v (i * 8)) 0xFFL))
  done

let add_head buf major n =
  let tag = major lsl 5 in
  if n < 24 then add_byte buf (tag lor n)
  else if n < 0x100 then (
    add_byte buf (tag lor 24);
    add_byte buf n)
  else if n < 0x10000 then (
    add_byte buf (tag lor 25);
    add_be buf 2 n)
  else if n < 0x100000000 then (
    add_byte buf (tag lor 26);
    add_be buf 4 n)
  else (
    add_byte buf (tag lor 27);
    add_be buf 8 n)

let invalid msg = invalid_arg ("Nmcbor.encode: " ^ msg)

let rec encode (v : t) : string =
  let buf = Buffer.create 32 in
  let rec enc v =
    match v with
    | Null -> add_byte buf 0xF6
    | Bool false -> add_byte buf 0xF4
    | Bool true -> add_byte buf 0xF5
    | Int n ->
        if not (int_ok n) then
          invalid "integer outside the supported |v| < 2^62 range"
        else if n >= 0 then add_head buf 0 n
        else add_head buf 1 (-1 - n)
    | Bytes s ->
        add_head buf 2 (String.length s);
        Buffer.add_string buf s
    | Text s ->
        if not (is_valid_utf8 s) then invalid "text string is not valid UTF-8";
        add_head buf 3 (String.length s);
        Buffer.add_string buf s
    | Array l ->
        add_head buf 4 (List.length l);
        List.iter enc l
    | Map kvs ->
        (* Encode every key and value on its own, then order the encoded keys
           bytewise.  RFC 8949 §4.2.1 orders the *encoded* keys, so two keys
           with different lengths compare by their encodings, not by type. *)
        let pairs = List.map (fun (k, v) -> (encode k, encode v)) kvs in
        let sorted =
          List.stable_sort (fun (a, _) (b, _) -> String.compare a b) pairs
        in
        (* Adjacent equal encoded keys are duplicates. *)
        let rec check prev = function
          | [] -> ()
          | (k, _) :: tl ->
              (match prev with
              | Some p when String.compare p k = 0 -> invalid "duplicate map key"
              | _ -> ());
              check (Some k) tl
        in
        check None sorted;
        add_head buf 5 (List.length kvs);
        List.iter
          (fun (k, v) ->
            Buffer.add_string buf k;
            Buffer.add_string buf v)
          sorted
  in
  enc v;
  Buffer.contents buf

(* ------------------------------------------------------------------ *)
(* Decoding                                                            *)
(* ------------------------------------------------------------------ *)

exception Parse_error of error

let decode ?(max_bytes = default_max_bytes) ?(max_depth = default_max_depth)
    (s : string) : (t, error) result =
  if String.length s > max_bytes then Error Too_large
  else begin
    let n = String.length s in
    let pos = ref 0 in
    let fail e = raise (Parse_error e) in
    let byte () =
      if !pos >= n then fail Truncated;
      let v = Char.code (String.unsafe_get s !pos) in
      incr pos;
      v
    in
    let take len =
      if len < 0 || len > n - !pos then fail Truncated;
      let out = String.sub s !pos len in
      pos := !pos + len;
      out
    in
    let head_int ai =
      if ai < 24 then ai
      else if ai = 24 then
        let v = byte () in
        if v < 24 then fail Non_minimal else v
      else if ai = 25 then
        let hi = byte () in
        let lo = byte () in
        let v = (hi lsl 8) lor lo in
        if v < 0x100 then fail Non_minimal else v
      else if ai = 26 then begin
        let b0 = byte () in
        let b1 = byte () in
        let b2 = byte () in
        let b3 = byte () in
        (* Assemble in Int64: on wasm32 an OCaml int is 31-bit, so the
           intermediate (b0 lsl 24) of a legitimate 4-byte head can overflow.
           Values outside the platform's int range fail closed. *)
        let v =
          Int64.logor
            (Int64.shift_left (Int64.of_int b0) 24)
            (Int64.logor
               (Int64.shift_left (Int64.of_int b1) 16)
               (Int64.logor
                  (Int64.shift_left (Int64.of_int b2) 8)
                  (Int64.of_int b3)))
        in
        if Int64.compare v 0x10000L < 0 then fail Non_minimal;
        if Int64.compare v (Int64.of_int max_int) > 0 then fail Int_out_of_range;
        Int64.to_int v
      end
      else if ai = 27 then begin
        let v = ref 0L in
        for _ = 1 to 8 do
          v := Int64.logor (Int64.shift_left !v 8) (Int64.of_int (byte ()))
        done;
        if Int64.compare !v 0L < 0 then fail Int_out_of_range;
        if Int64.compare !v (Int64.of_int max_int) > 0 then fail Int_out_of_range;
        let v = Int64.to_int !v in
        if v < 0x100000000 then fail Non_minimal else v
      end
      else if ai = 31 then fail Indefinite_length
      else fail Unsupported
    in
    let rec value depth =
      if depth > max_depth then fail Too_deep;
      let ib = byte () in
      let major = ib lsr 5 in
      let ai = ib land 0x1F in
      match major with
      | 0 -> Int (head_int ai)
      | 1 ->
          let k = head_int ai in
          let v = -1 - k in
          if not (int_ok v) then fail Int_out_of_range else Int v
      | 2 -> Bytes (take (head_int ai))
      | 3 ->
          let len = head_int ai in
          let str = take len in
          if not (is_valid_utf8 str) then fail Invalid_utf8;
          Text str
      | 4 ->
          let len = head_int ai in
          (* Every item needs at least one byte; check before allocating. *)
          if len > n - !pos then fail Truncated;
          let rec items i acc =
            if i = len then Array (List.rev acc)
            else items (i + 1) (value (depth + 1) :: acc)
          in
          items 0 []
      | 5 ->
          let len = head_int ai in
          if len > (n - !pos) / 2 then fail Truncated;
          let rec pairs i prev acc =
            if i = len then Map (List.rev acc)
            else begin
              let start = !pos in
              let k = value (depth + 1) in
              let stop = !pos in
              let raw = String.sub s start (stop - start) in
              (match prev with
              | Some p ->
                  let c = String.compare p raw in
                  if c = 0 then fail Duplicate_key
                  else if c > 0 then fail Unsorted_keys
              | None -> ());
              let v = value (depth + 1) in
              pairs (i + 1) (Some raw) ((k, v) :: acc)
            end
          in
          pairs 0 None []
      | 6 -> fail Unsupported
      | _ ->
          (* major type 7: only false (20), true (21) and null (22) are in the
             data model; undefined, floats and extended simple values are out. *)
          if ai = 20 then Bool false
          else if ai = 21 then Bool true
          else if ai = 22 then Null
          else if ai = 31 then fail Indefinite_length
          else fail Unsupported
    in
    match value 0 with
    | v ->
        if !pos <> n then Error Trailing_bytes else Ok v
    | exception Parse_error e -> Error e
  end

(* ------------------------------------------------------------------ *)
(* Helpers                                                             *)
(* ------------------------------------------------------------------ *)

(* Structural equality over the data model. No floats are representable, so
   OCaml's structural comparison is exact and cannot be fooled by NaN. *)
let equal (a : t) (b : t) : bool = a = b

let map_find ~(key : t) (m : t) : t option =
  match m with
  | Map kvs -> ( match List.assoc_opt key kvs with Some v -> Some v | None -> None)
  | _ -> None

let map_mem ~(key : t) (m : t) : bool =
  match m with
  | Map kvs -> List.mem_assoc key kvs
  | _ -> false

(** Strict accessor for the association list of a map.  A non-map is an
    error rather than an empty list, so a caller cannot silently accept the
    wrong shape. *)
let map_bindings (m : t) : ((t * t) list, error) result =
  match m with Map kvs -> Ok kvs | _ -> Error Not_a_map

(** Strict accessor: the value behind a map key, or `Not_a_map` / a missing
    key as an error. *)
let map_get ~(key : t) (m : t) : (t, error) result =
  match m with
  | Map kvs -> ( match List.assoc_opt key kvs with Some v -> Ok v | None -> Error Not_a_map)
  | _ -> Error Not_a_map

(** Iterate a map in canonical order.  The callback cannot skip or reorder
    entries; `Not_a_map` is returned for any other value. *)
let map_iter (f : t -> t -> unit) (m : t) : (unit, error) result =
  match m with
  | Map kvs ->
      List.iter (fun (k, v) -> f k v) kvs;
      Ok ()
  | _ -> Error Not_a_map