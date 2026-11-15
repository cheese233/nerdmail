(** Window derivation for sub-certificates (spec §6.2); the exact formulas are
    in the implementation comment and in docs/CERTS.md §6.

    The same function derives device (k = 11), agent (k = 6) and ingest (k = 11)
    chains; there is no role special case.  The Root's secret is K_cert and is
    supplied by the caller, never derived here (the Coq Root model uses
    k = 32). *)

type window = {
  w : int;
  s : string;
  deleg : string;
  sk : string;  (** 32-byte mKEM seed (persistence form of sk_w) *)
  pk : string;  (** 1186-byte pk_w *)
}

type t = {
  seed : string;  (** empty on the {!from_tip} route *)
  s_wlast : string;
  windows : window list;  (** ascending *)
  pk_root : string;  (** RFC 6962 MTH over the windows *)
}

type error =
  | Seed_material
  | Secret_length
  | Rho_length
  | Salt_length
  | Window_order
  | Too_many_windows
  | Count
  | Window_out_of_range
  | Bad_not_after
  | Kem of Nmcore.Mkem.error

val error_to_string : error -> string

val max_windows : int
(** 4096; a sanity bound, the largest real device chain is 49 windows. *)

val derive_chain :
  rho:string ->
  k:int ->
  w_first:int ->
  w_last:int ->
  relaunch_salt:string ->
  seed_material:(string * string) ->
  string ->
  (t, error) result
(** [derive_chain ~rho ~k ~w_first ~w_last ~relaunch_salt ~seed_material
    secret_parent] where [seed_material] is
    [(H("cert-sans-root", c), c.holder.sig_pub)] and [relaunch_salt] is
    [c.anchor.root]. *)

val from_tip :
  rho:string -> k:int -> w_last:int -> count:int -> s_wlast:string ->
  (t, error) result
(** Regenerate the same windows backwards from `s_wlast` (§6.2's tip
    delivery).  [seed] is "" and [k] only validates the exponent: the tip route
    needs no [w_first] other than `w_last - count + 1`. *)

val deleg_for_child :
  parent_k:int -> parent_windows:window list -> child_not_after:int ->
  (string, error) result
(** `pw = (child_not_after - 1) >> parent_k`; returns `deleg_pw`, or
    [Window_out_of_range].  The Root has no derived window chain: its secret is
    K_cert and is passed directly as [derive_chain]'s [secret_parent].  For a
    Root parent a caller that wants one code path may pass `parent_k = 32`
    (the Coq Root model's infinity placeholder) and a synthetic singleton
    window `{w = 0; deleg = K_cert; ...}`; real children never have
    `not_after >> 32 != 0` in the protocol's lifetime. *)

val derive_for_cert :
  rho:string -> cert:Cert.t -> secret_parent:string -> (t, error) result
(** Uses the certificate's k/w_first/w_last, anchor root, sans-root hash and
    holder signing key; the role is not inspected. *)