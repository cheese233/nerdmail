(* NMCA v3 surface types (docs/CRYPTO-CORE.md §3.3).

   The names of the six error values, the five handle kinds and the eight key
   usages are frozen: they are what [version] prints and what the Worker
   dispatcher matches on.  This module carries no secret material and no
   behaviour beyond the stable integer/text encodings. *)

type kind = Aead | Hmac | Kem_sk | Ed_sk | Rsa_sk

let kind_to_string = function
  | Aead -> "aead"
  | Hmac -> "hmac"
  | Kem_sk -> "kem_sk"
  | Ed_sk -> "ed_sk"
  | Rsa_sk -> "rsa_sk"

let kind_to_int = function
  | Aead -> 0
  | Hmac -> 1
  | Kem_sk -> 2
  | Ed_sk -> 3
  | Rsa_sk -> 4

let kind_of_int = function
  | 0 -> Some Aead
  | 1 -> Some Hmac
  | 2 -> Some Kem_sk
  | 3 -> Some Ed_sk
  | 4 -> Some Rsa_sk
  | _ -> None

let kind_of_string = function
  | "aead" -> Some Aead
  | "hmac" -> Some Hmac
  | "kem_sk" -> Some Kem_sk
  | "ed_sk" -> Some Ed_sk
  | "rsa_sk" -> Some Rsa_sk
  | _ -> None

let kind_all = [ Aead; Hmac; Kem_sk; Ed_sk; Rsa_sk ]

type usage = Nmc | Wrap | Vault | Cert | Log | Ingest | Req | Dkim

let usage_to_string = function
  | Nmc -> "nmc"
  | Wrap -> "wrap"
  | Vault -> "vault"
  | Cert -> "cert"
  | Log -> "log"
  | Ingest -> "ingest"
  | Req -> "req"
  | Dkim -> "dkim"

let usage_to_int = function
  | Nmc -> 0
  | Wrap -> 1
  | Vault -> 2
  | Cert -> 3
  | Log -> 4
  | Ingest -> 5
  | Req -> 6
  | Dkim -> 7

let usage_of_int = function
  | 0 -> Some Nmc
  | 1 -> Some Wrap
  | 2 -> Some Vault
  | 3 -> Some Cert
  | 4 -> Some Log
  | 5 -> Some Ingest
  | 6 -> Some Req
  | 7 -> Some Dkim
  | _ -> None

let usage_of_string = function
  | "nmc" -> Some Nmc
  | "wrap" -> Some Wrap
  | "vault" -> Some Vault
  | "cert" -> Some Cert
  | "log" -> Some Log
  | "ingest" -> Some Ingest
  | "req" -> Some Req
  | "dkim" -> Some Dkim
  | _ -> None

let usage_all = [ Nmc; Wrap; Vault; Cert; Log; Ingest; Req; Dkim ]

(* §3.3's error taxonomy.  [Ok] is the ABI's success value, not OCaml's
   [Stdlib.Ok]; the two never meet because operations return
   [(_, error) result] and match [Stdlib.Ok] explicitly. *)
type error = Ok | Err_auth | Err_input | Err_usage | Err_unsupported | Err_internal

let error_to_string = function
  | Ok -> "OK"
  | Err_auth -> "ERR_AUTH"
  | Err_input -> "ERR_INPUT"
  | Err_usage -> "ERR_USAGE"
  | Err_unsupported -> "ERR_UNSUPPORTED"
  | Err_internal -> "ERR_INTERNAL"

let error_to_int = function
  | Ok -> 0
  | Err_auth -> 1
  | Err_input -> 2
  | Err_usage -> 3
  | Err_unsupported -> 4
  | Err_internal -> 5

let error_of_int = function
  | 0 -> Some Ok
  | 1 -> Some Err_auth
  | 2 -> Some Err_input
  | 3 -> Some Err_usage
  | 4 -> Some Err_unsupported
  | 5 -> Some Err_internal
  | _ -> None

(* The ABI's opaque capability.  The Worker implementation is a monotone u32
   index into a per-instance handle table (§3.3: "Worker: u32 句柄"). *)
type handle = int

let handle_to_int (h : handle) = h

type info = {
  impl : string;
  abi : int;
  profile : string;
  ops : string list;
}

let info_to_lines (i : info) : string list =
  let head =
    [
      Printf.sprintf "impl %s" i.impl;
      Printf.sprintf "abi %d" i.abi;
      Printf.sprintf "profile %s" i.profile;
      Printf.sprintf "ops %d" (List.length i.ops);
    ]
  in
  head @ List.map (fun op -> "op " ^ op) (List.sort compare i.ops)