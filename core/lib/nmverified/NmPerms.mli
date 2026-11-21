
type coq_Perms = { read_inbound : bool; read_body : bool; vault : bool;
                   search : bool; send : bool; state_write : bool;
                   draft : bool; ingest : bool; dns : bool; admin : bool;
                   delegate : int; hist_from_e : int option;
                   since_s : int option }

val read_inbound : coq_Perms -> bool

val read_body : coq_Perms -> bool

val vault : coq_Perms -> bool

val search : coq_Perms -> bool

val send : coq_Perms -> bool

val state_write : coq_Perms -> bool

val draft : coq_Perms -> bool

val ingest : coq_Perms -> bool

val dns : coq_Perms -> bool

val admin : coq_Perms -> bool

val delegate : coq_Perms -> int

val hist_from_e : coq_Perms -> int option

val since_s : coq_Perms -> int option

val lower_bound_sub : int option -> int option -> bool

val subset : coq_Perms -> coq_Perms -> bool

val agent_perms_ok : coq_Perms -> bool

val ingest_perms : coq_Perms

val is_none : 'a1 option -> bool

val ingest_only : coq_Perms -> bool

val full_perms : coq_Perms

val readonly_perms : coq_Perms

val metadata_perms : coq_Perms

val agent_read_perms : coq_Perms
