open NmPerms
open NmTime

type coq_Role =
| Device
| Agent
| Ingest

(** val coq_Role_rect : 'a1 -> 'a1 -> 'a1 -> coq_Role -> 'a1 **)

let coq_Role_rect f f0 f1 = function
| Device -> f
| Agent -> f0
| Ingest -> f1

(** val coq_Role_rec : 'a1 -> 'a1 -> 'a1 -> coq_Role -> 'a1 **)

let coq_Role_rec f f0 f1 = function
| Device -> f
| Agent -> f0
| Ingest -> f1

(** val role_eqb : coq_Role -> coq_Role -> bool **)

let role_eqb a b =
  match a with
  | Device -> (match b with
               | Device -> true
               | _ -> false)
  | Agent -> (match b with
              | Agent -> true
              | _ -> false)
  | Ingest -> (match b with
               | Ingest -> true
               | _ -> false)

type coq_Cert = { role : coq_Role; is_root : bool; parent_hash : string;
                  parent_ok : bool; sig_ok : bool;
                  grant_hash : string option; grant_ok : bool;
                  grant_not_after : int option; holder_sig : string;
                  holder_kem : string; k : int; w_first : int; w_last : 
                  int; anchor_slot : int; perms : coq_Perms;
                  pk_root : string option }

(** val role : coq_Cert -> coq_Role **)

let role c =
  c.role

(** val is_root : coq_Cert -> bool **)

let is_root c =
  c.is_root

(** val parent_hash : coq_Cert -> string **)

let parent_hash c =
  c.parent_hash

(** val parent_ok : coq_Cert -> bool **)

let parent_ok c =
  c.parent_ok

(** val sig_ok : coq_Cert -> bool **)

let sig_ok c =
  c.sig_ok

(** val grant_hash : coq_Cert -> string option **)

let grant_hash c =
  c.grant_hash

(** val grant_ok : coq_Cert -> bool **)

let grant_ok c =
  c.grant_ok

(** val grant_not_after : coq_Cert -> int option **)

let grant_not_after c =
  c.grant_not_after

(** val holder_sig : coq_Cert -> string **)

let holder_sig c =
  c.holder_sig

(** val holder_kem : coq_Cert -> string **)

let holder_kem c =
  c.holder_kem

(** val k : coq_Cert -> int **)

let k c =
  c.k

(** val w_first : coq_Cert -> int **)

let w_first c =
  c.w_first

(** val w_last : coq_Cert -> int **)

let w_last c =
  c.w_last

(** val anchor_slot : coq_Cert -> int **)

let anchor_slot c =
  c.anchor_slot

(** val perms : coq_Cert -> coq_Perms **)

let perms c =
  c.perms

(** val pk_root : coq_Cert -> string option **)

let pk_root c =
  c.pk_root

(** val start : coq_Cert -> int **)

let start c =
  start_of c.k c.w_first

(** val not_after : coq_Cert -> int **)

let not_after c =
  not_after_of c.k c.w_last

(** val lifetime : coq_Cert -> int **)

let lifetime c =
  (fun a b -> if b <= a then a - b else 0) (not_after c) (start c)

(** val valid_at : coq_Cert -> int -> bool -> bool **)

let valid_at c s revoked =
  (&&) ((&&) ((<=) (start c) s) ((<) s (not_after c))) (not revoked)

(** val coq_ROOT_K : int **)

let coq_ROOT_K =
  Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    0)))))))))))))))))))))))))))))))

(** val root_perms : coq_Perms **)

let root_perms =
  { read_inbound = true; read_body = true; vault = true; search = true;
    send = true; state_write = true; draft = true; ingest = true; dns = true;
    admin = true; delegate = (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ
    0)))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))));
    hist_from_e = None; since_s = None }

(** val root : coq_Cert **)

let root =
  { role = Device; is_root = true; parent_hash = "ik_pub"; parent_ok = true;
    sig_ok = true; grant_hash = None; grant_ok = true; grant_not_after =
    None; holder_sig = ""; holder_kem = ""; k = coq_ROOT_K; w_first = 0;
    w_last = 0; anchor_slot = 0; perms = root_perms; pk_root = None }

(** val delegate_rule_b : coq_Cert -> coq_Cert -> bool **)

let delegate_rule_b p c =
  match c.role with
  | Ingest -> p.perms.ingest
  | _ ->
    (&&) ((<=) (Stdlib.Int.succ 0) p.perms.delegate)
      ((<) c.perms.delegate p.perms.delegate)

(** val window_rules_b : coq_Cert -> coq_Cert -> bool **)

let window_rules_b p c =
  (&&) ((<=) c.k p.k) ((<=) c.w_first c.w_last)

(** val containment_rules_b : coq_Cert -> coq_Cert -> bool **)

let containment_rules_b p c =
  (&&) ((<=) (start p) (start c)) ((<=) (not_after c) (not_after p))

(** val subset_rule_b : coq_Cert -> coq_Cert -> bool **)

let subset_rule_b p c =
  subset c.perms p.perms

(** val anchor_rules_b : coq_Cert -> coq_Cert -> bool **)

let anchor_rules_b p c =
  (&&) ((<=) p.anchor_slot c.anchor_slot)
    ((<=) (align_down c.anchor_slot c.k) (start c))

(** val device_rule_b : coq_Cert -> coq_Cert -> bool **)

let device_rule_b p c =
  (&&) ((&&) p.is_root ((=) c.k coq_K_DEV)) ((<=) (lifetime c) coq_MAX_DEV)

(** val agent_span_ok_b : coq_Cert -> bool **)

let agent_span_ok_b c =
  (<=)
    (( + ) ((fun a b -> if b <= a then a - b else 0) c.w_last c.w_first)
      (Stdlib.Int.succ 0)) coq_AGENT_SPAN

(** val grant_deadline_rule_b : coq_Cert -> bool **)

let grant_deadline_rule_b c =
  match c.grant_not_after with
  | Some g -> (<=) (not_after c) g
  | None -> false

(** val agent_rule_b : coq_Cert -> coq_Cert -> bool **)

let agent_rule_b p c =
  (&&)
    ((&&)
      ((&&)
        ((&&)
          ((&&) ((&&) (role_eqb p.role Device) (not p.is_root))
            ((=) c.k coq_K_AGENT)) (agent_span_ok_b c)) c.grant_ok)
      (grant_deadline_rule_b c)) (agent_perms_ok c.perms)

(** val ingest_rule_b : coq_Cert -> bool **)

let ingest_rule_b c =
  (&&)
    ((&&) ((&&) ((=) c.k coq_K_DEV) ((<=) (lifetime c) coq_MAX_INGEST))
      (ingest_only c.perms)) (is_none c.pk_root)

(** val role_rule_b : coq_Cert -> coq_Cert -> bool **)

let role_rule_b p c =
  match c.role with
  | Device -> device_rule_b p c
  | Agent -> agent_rule_b p c
  | Ingest -> ingest_rule_b c

(** val check : coq_Cert -> coq_Cert -> bool **)

let check p c =
  (&&)
    ((&&)
      ((&&)
        ((&&)
          ((&&) ((&&) ((&&) c.parent_ok c.sig_ok) (delegate_rule_b p c))
            (window_rules_b p c)) (containment_rules_b p c))
        (subset_rule_b p c)) (anchor_rules_b p c)) (role_rule_b p c)
