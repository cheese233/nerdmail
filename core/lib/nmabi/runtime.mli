(** Per-instance ABI runtime state (entropy seam and the §3.7.1 RHO table).

    The entropy source is injectable so the same profile runs in native tests
    (deterministic source), under wasmtime (host [random_get] through the
    runtime's host seed) and under the Cloudflare shim
    ([crypto.getRandomValues]).  The RHO table is the baseline resolution of
    §3.3's [rho_id]-only entry points. *)

type error = Types.error

val rho_length : int
(** 32. *)
val rho_id_length : int
(** 8. *)

val register_rho : rho_id:string -> rho:string -> unit
(** Registers the public matrix seed for an id.  Wrong lengths are ignored;
    [rho_of_id] then reports [ERR_INPUT]. *)
val rho_of_id : string -> (string, error) result
val clear_rho : unit -> unit
(** Test hook: forget every registered RHO. *)

val set_entropy : (int -> (string, Types.error) result) -> unit
val random_bytes : int -> (string, error) result
(** Calls the installed source and enforces the requested length.  The default
    source is [ERR_INTERNAL] ("no entropy source installed"), never weak
    bytes. *)
val use_host_entropy : unit -> unit
(** Installs a SHAKE-256 DRBG seeded from the OCaml runtime's host seed (48
    bytes; WASI [random_get] under wasmtime and the Workers shim). *)
val deterministic_entropy : string -> int -> (string, Types.error) result
(** Test source: SHAKE-256(seed || u64be counter). *)

val to_bytes : string -> Bytes.t

val suite_of_int : int -> (int, error) result
(** The registered §3.1 suites 0x0001 / 0x0002; everything else is
    [ERR_UNSUPPORTED]. *)

val mkem_error : Nmcore.Mkem.error -> Types.error