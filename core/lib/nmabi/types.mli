(** Types of the NMCA v3 ABI (docs/CRYPTO-CORE.md §3.3).

    The string forms below are the exact §3.3 wire names:
    [kind] is ["aead" | "hmac" | "kem_sk" | "ed_sk" | "rsa_sk"], [usage] is
    ["nmc" | "wrap" | "vault" | "cert" | "log" | "ingest" | "req" | "dkim"],
    and [error] is ["OK" | "ERR_AUTH" | "ERR_INPUT" | "ERR_USAGE" |
    "ERR_UNSUPPORTED" | "ERR_INTERNAL"].  Every [error_to_string] result is a
    fixed literal that never contains input bytes (§3.3, §17). *)

type kind = Aead | Hmac | Kem_sk | Ed_sk | Rsa_sk

val kind_to_string : kind -> string
val kind_to_int : kind -> int
(** 0..4, a stable local encoding for CBOR/JSON adapters. *)
val kind_of_int : int -> kind option
val kind_of_string : string -> kind option
val kind_all : kind list

type usage = Nmc | Wrap | Vault | Cert | Log | Ingest | Req | Dkim

val usage_to_string : usage -> string
val usage_to_int : usage -> int
val usage_of_int : int -> usage option
val usage_of_string : string -> usage option
val usage_all : usage list

type error = Ok | Err_auth | Err_input | Err_usage | Err_unsupported | Err_internal

val error_to_string : error -> string
val error_to_int : error -> int
(** 0..5 in the order above. *)
val error_of_int : int -> error option

(** A capability.  The seal and full profiles use monotone, never-reused
    integers; [drop] erases the slot. *)
type handle = int

val handle_to_int : handle -> int

type info = {
  impl : string;
  abi : int;
  profile : string;
  ops : string list;
}

val info_to_lines : info -> string list
(** The [version] command's stable rendering: [impl], [abi], [profile],
    [ops <count>] followed by one [op <name>] line per operation, sorted. *)