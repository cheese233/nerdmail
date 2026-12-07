(* Client receive verification time checks and result grading
   (docs/CRYPTO-CORE.md §10.2–§10.3). *)

let delta = NmTime.coq_DELTA
let delta_late = 512 (* 2^9 slots ≈ 1.7 hours, §10.2 *)

type time_verdict = { ok : bool; wide_window : bool }

let check_time ~t_lo ~t_hi ~s_recv ~anchor_canonical ~ingest_cert_valid =
  let ok =
    anchor_canonical && ingest_cert_valid
    && t_lo >= 0 && t_hi >= 0 && s_recv >= 0
    && t_lo <= s_recv
    && s_recv <= t_lo + delta
    && s_recv <= t_hi
  in
  let wide_window = t_hi - s_recv > delta_late in
  { ok; wide_window }

type dnssec_status = Secure | Insecure | Bogus

type grade =
  | Independent_verified
  | Platform_attested
  | Weak_attested
  | Unaligned
  | Failed

let grade_to_string = function
  | Independent_verified -> "independent_verified"
  | Platform_attested -> "platform_attested"
  | Weak_attested -> "weak_attested"
  | Unaligned -> "unaligned"
  | Failed -> "failed"

let evaluate ~raw_hash_ok ~dkim_ok ~dmarc_aligned ~dnssec ~time_ok
    ~ingest_cert_valid ~anchor_present ~dns_split =
  if (not raw_hash_ok) || (not dkim_ok) || dnssec = Bogus then Failed
  else if not dmarc_aligned then Unaligned
  else
    match dnssec with
    | Secure -> if time_ok then Independent_verified else Failed
    | Insecure ->
        if (not ingest_cert_valid) || (not anchor_present) || dns_split then
          Weak_attested
        else if time_ok then Platform_attested
        else Failed
    | Bogus -> Failed
