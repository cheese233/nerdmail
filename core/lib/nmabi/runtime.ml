(* Per-instance ABI runtime state: the entropy seam and the RHO resolution
   table of §3.7.1.

   {2 Entropy}

   [Nmcore] is pure OCaml and has no CSPRNG by design (no Unix, no FFI, no C
   stubs).  The ABI therefore carries an injectable entropy source:

   - tests and native drivers call [set_entropy];
   - the two WASI executables call [use_host_entropy], which seeds a SHAKE-256
     DRBG from the OCaml runtime's host seed.  Under wasm_of_ocaml's WASI
     backend that host seed is fetched with
     [wasi_snapshot_preview1.random_get], i.e. the actual entropy source is the
     host: wasmtime's getrandom or the Cloudflare shim's
     [crypto.getRandomValues].  The DRBG keeps the spec's v2 shape (SHAKE-256
     state mixed with host entropy and a counter) and is one instance per
     module instantiation, matching §3.4's "one instance per request".

   {2 RHO}

   §3.3 passes only the 8-byte [rho_id]; the baseline resolves the public
   matrix seed [RHO] by id (§3.7.1).  This module is that baseline table.  A
   caller registers RHO with [register_rho]; the full profile's
   [kem_from_seed] and [kem_generate] may also take an explicit [~rho]
   (the P7 deviation documented in docs/ABI.md), and every entry point
   re-derives [rho_id] and fails on a mismatch. *)

type error = Types.error

let rho_length = 32
let rho_id_length = 8

let rho_table : (string, string) Hashtbl.t = Hashtbl.create 8

let register_rho ~rho_id ~rho =
  if String.length rho_id = rho_id_length && String.length rho = rho_length then
    Hashtbl.replace rho_table rho_id rho

let rho_of_id rho_id =
  if String.length rho_id <> rho_id_length then Error Types.Err_input
  else
    match Hashtbl.find_opt rho_table rho_id with
    | Some rho when String.length rho = rho_length -> Ok rho
    | _ -> Error Types.Err_input

(* The digest of the registered RHO table is not part of the ABI; [clear] is a
   test hook that makes a profile unable to resolve RHO again. *)
let clear_rho () = Hashtbl.reset rho_table

(* ------------------------------------------------------------------ *)
(* Entropy                                                             *)
(* ------------------------------------------------------------------ *)

let source : (int -> (string, Types.error) result) ref =
  ref (fun _ -> Error Types.Err_internal)

let set_entropy f = source := f

let max_random = 1 lsl 20

let random_bytes n =
  if n < 0 || n > max_random then Error Types.Err_input
  else
    match !source n with
    | Stdlib.Ok s when String.length s = n -> Stdlib.Ok s
    | Stdlib.Ok _ -> Error Types.Err_internal
    | Stdlib.Error e -> Stdlib.Error e

(* The host seed is 48 bytes (384 bits): under wasm32-wasi [caml_sys_random_seed]
   fills twelve 32-bit words from random_get.  [Random.State.make_self_init]
   goes through that path; the resulting state is used only to expand the seed
   once. *)
let host_seed () =
  let st = Random.State.make_self_init () in
  String.init 48 (fun _ -> Char.chr (Random.State.bits st land 0xff))

let use_host_entropy () =
  let seed = host_seed () in
  let counter = ref 0 in
  source :=
    fun n ->
      if n < 0 || n > max_random then Error Types.Err_input
      else
        let c = !counter in
        incr counter;
        let input = seed ^ Nmcore.Bytes_util.u64_be (Int64.of_int c) in
        Stdlib.Ok (Nmcore.Sha3.shake256 ~out_len:n input)

(* Deterministic source for tests: SHAKE-256(seed || u64 counter). *)
let deterministic_entropy (seed : string) =
  let counter = ref 0 in
  fun n ->
    if n < 0 || n > max_random then Error Types.Err_input
    else
      let c = !counter in
      incr counter;
      Stdlib.Ok
        (Nmcore.Sha3.shake256 ~out_len:n
           (seed ^ Nmcore.Bytes_util.u64_be (Int64.of_int c)))

(* ------------------------------------------------------------------ *)
(* Small conversions shared by both profiles                           *)
(* ------------------------------------------------------------------ *)

let to_bytes (s : string) : Bytes.t = Bytes.of_string s

let suite_of_int suite =
  if suite = 0x0001 || suite = 0x0002 then Stdlib.Ok suite
  else Stdlib.Error Types.Err_unsupported

(* Map a primitive error to the ABI taxonomy.  No primitive error carries input
   bytes, so this cannot leak any. *)
let mkem_error = function
  | Nmcore.Mkem.Randomness_length -> Types.Err_internal
  | Nmcore.Mkem.Header_invalid -> Types.Err_input
  | Nmcore.Mkem.Header_kem -> Types.Err_input
  | Nmcore.Mkem.Header_rho_mismatch -> Types.Err_input
  | _ -> Types.Err_input