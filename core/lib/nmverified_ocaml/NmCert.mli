open NmPerms
open NmTime

type coq_Role =
| Device
| Agent
| Ingest

val coq_Role_rect : 'a1 -> 'a1 -> 'a1 -> coq_Role -> 'a1

val coq_Role_rec : 'a1 -> 'a1 -> 'a1 -> coq_Role -> 'a1

val role_eqb : coq_Role -> coq_Role -> bool

type coq_Cert = { role : coq_Role; is_root : bool; parent_hash : string;
                  parent_ok : bool; sig_ok : bool;
                  grant_hash : string option; grant_ok : bool;
                  grant_not_after : int option; holder_sig : string;
                  holder_kem : string; k : int; w_first : int; w_last : 
                  int; anchor_slot : int; perms : coq_Perms;
                  pk_root : string option }

val role : coq_Cert -> coq_Role

val is_root : coq_Cert -> bool

val parent_hash : coq_Cert -> string

val parent_ok : coq_Cert -> bool

val sig_ok : coq_Cert -> bool

val grant_hash : coq_Cert -> string option

val grant_ok : coq_Cert -> bool

val grant_not_after : coq_Cert -> int option

val holder_sig : coq_Cert -> string

val holder_kem : coq_Cert -> string

val k : coq_Cert -> int

val w_first : coq_Cert -> int

val w_last : coq_Cert -> int

val anchor_slot : coq_Cert -> int

val perms : coq_Cert -> coq_Perms

val pk_root : coq_Cert -> string option

val start : coq_Cert -> int

val not_after : coq_Cert -> int

val lifetime : coq_Cert -> int

val valid_at : coq_Cert -> int -> bool -> bool

val coq_ROOT_K : int

val root_perms : coq_Perms

val root : coq_Cert

val delegate_rule_b : coq_Cert -> coq_Cert -> bool

val window_rules_b : coq_Cert -> coq_Cert -> bool

val containment_rules_b : coq_Cert -> coq_Cert -> bool

val subset_rule_b : coq_Cert -> coq_Cert -> bool

val anchor_rules_b : coq_Cert -> coq_Cert -> bool

val device_rule_b : coq_Cert -> coq_Cert -> bool

val agent_span_ok_b : coq_Cert -> bool

val grant_deadline_rule_b : coq_Cert -> bool

val agent_rule_b : coq_Cert -> coq_Cert -> bool

val ingest_rule_b : coq_Cert -> bool

val role_rule_b : coq_Cert -> coq_Cert -> bool

val check : coq_Cert -> coq_Cert -> bool
