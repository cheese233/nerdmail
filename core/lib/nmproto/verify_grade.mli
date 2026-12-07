(** Client receive verification time checks and result grading
    (docs/CRYPTO-CORE.md §10.2–§10.3). *)

val delta : int
(** [δ = 32] slots (§2). *)

val delta_late : int
(** [Δ_LATE = 2^9 = 512] slots ≈ 1.7 hours (§10.2). *)

type time_verdict = {
  ok : bool;
  wide_window : bool;
      (** [true] when [T_hi - s_recv > Δ_LATE], advising the UI to note a wide
          attestation window (§10.2). *)
}

val check_time :
  t_lo:int ->
  t_hi:int ->
  s_recv:int ->
  anchor_canonical:bool ->
  ingest_cert_valid:bool ->
  time_verdict
(** Evaluates §10.2:
    [anchor_canonical ∧ ingest_cert_valid ∧ t_lo <= s_recv <= t_lo + δ ∧ s_recv <= t_hi]. *)

type dnssec_status = Secure | Insecure | Bogus

type grade =
  | Independent_verified
  | Platform_attested
  | Weak_attested
  | Unaligned
  | Failed

val grade_to_string : grade -> string

val evaluate :
  raw_hash_ok:bool ->
  dkim_ok:bool ->
  dmarc_aligned:bool ->
  dnssec:dnssec_status ->
  time_ok:bool ->
  ingest_cert_valid:bool ->
  anchor_present:bool ->
  dns_split:bool ->
  grade
(** Evaluates the §10.3 five-level verification grade. *)
