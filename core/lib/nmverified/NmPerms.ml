
type coq_Perms = { read_inbound : bool; read_body : bool; vault : bool;
                   search : bool; send : bool; state_write : bool;
                   draft : bool; ingest : bool; dns : bool; admin : bool;
                   delegate : int; hist_from_e : int option;
                   since_s : int option }

(** val read_inbound : coq_Perms -> bool **)

let read_inbound p =
  p.read_inbound

(** val read_body : coq_Perms -> bool **)

let read_body p =
  p.read_body

(** val vault : coq_Perms -> bool **)

let vault p =
  p.vault

(** val search : coq_Perms -> bool **)

let search p =
  p.search

(** val send : coq_Perms -> bool **)

let send p =
  p.send

(** val state_write : coq_Perms -> bool **)

let state_write p =
  p.state_write

(** val draft : coq_Perms -> bool **)

let draft p =
  p.draft

(** val ingest : coq_Perms -> bool **)

let ingest p =
  p.ingest

(** val dns : coq_Perms -> bool **)

let dns p =
  p.dns

(** val admin : coq_Perms -> bool **)

let admin p =
  p.admin

(** val delegate : coq_Perms -> int **)

let delegate p =
  p.delegate

(** val hist_from_e : coq_Perms -> int option **)

let hist_from_e p =
  p.hist_from_e

(** val since_s : coq_Perms -> int option **)

let since_s p =
  p.since_s

(** val lower_bound_sub : int option -> int option -> bool **)

let lower_bound_sub p = function
| Some b -> (match p with
             | Some a -> (<=) b a
             | None -> false)
| None -> true

(** val subset : coq_Perms -> coq_Perms -> bool **)

let subset p q =
  (&&)
    ((&&)
      ((&&)
        ((&&)
          ((&&)
            ((&&)
              ((&&)
                ((&&)
                  ((&&)
                    ((&&)
                      ((&&)
                        ((&&)
                          ((fun b1 b2 -> if b1 then b2 else true)
                            p.read_inbound q.read_inbound)
                          ((fun b1 b2 -> if b1 then b2 else true) p.read_body
                            q.read_body))
                        ((fun b1 b2 -> if b1 then b2 else true) p.vault
                          q.vault))
                      ((fun b1 b2 -> if b1 then b2 else true) p.search
                        q.search))
                    ((fun b1 b2 -> if b1 then b2 else true) p.send q.send))
                  ((fun b1 b2 -> if b1 then b2 else true) p.state_write
                    q.state_write))
                ((fun b1 b2 -> if b1 then b2 else true) p.draft q.draft))
              ((fun b1 b2 -> if b1 then b2 else true) p.ingest q.ingest))
            ((fun b1 b2 -> if b1 then b2 else true) p.dns q.dns))
          ((fun b1 b2 -> if b1 then b2 else true) p.admin q.admin))
        ((<=) p.delegate q.delegate))
      (lower_bound_sub p.hist_from_e q.hist_from_e))
    (lower_bound_sub p.since_s q.since_s)

(** val agent_perms_ok : coq_Perms -> bool **)

let agent_perms_ok p =
  (&&)
    ((&&)
      ((&&)
        ((&&)
          ((&&) ((&&) ((&&) (not p.vault) (not p.search)) (not p.send))
            (not p.ingest)) (not p.dns)) (not p.admin)) (not p.state_write))
    ((=) p.delegate 0)

(** val ingest_perms : coq_Perms **)

let ingest_perms =
  { read_inbound = false; read_body = false; vault = false; search = false;
    send = false; state_write = false; draft = false; ingest = true; dns =
    false; admin = false; delegate = 0; hist_from_e = None; since_s = None }

(** val is_none : 'a1 option -> bool **)

let is_none = function
| Some _ -> false
| None -> true

(** val ingest_only : coq_Perms -> bool **)

let ingest_only p =
  (&&)
    ((&&)
      ((&&)
        ((&&)
          ((&&)
            ((&&)
              ((&&)
                ((&&)
                  ((&&)
                    ((&&)
                      ((&&) ((&&) p.ingest (not p.read_inbound))
                        (not p.read_body)) (not p.vault)) (not p.search))
                  (not p.send)) (not p.state_write)) (not p.draft))
            (not p.dns)) (not p.admin)) ((=) p.delegate 0))
      (is_none p.hist_from_e)) (is_none p.since_s)

(** val full_perms : coq_Perms **)

let full_perms =
  { read_inbound = true; read_body = true; vault = true; search = true;
    send = true; state_write = true; draft = true; ingest = true; dns = true;
    admin = true; delegate = (Stdlib.Int.succ 0); hist_from_e = None;
    since_s = None }

(** val readonly_perms : coq_Perms **)

let readonly_perms =
  { read_inbound = true; read_body = true; vault = true; search = true;
    send = false; state_write = false; draft = false; ingest = false; dns =
    false; admin = false; delegate = 0; hist_from_e = None; since_s = None }

(** val metadata_perms : coq_Perms **)

let metadata_perms =
  { read_inbound = true; read_body = false; vault = false; search = false;
    send = false; state_write = false; draft = false; ingest = false; dns =
    false; admin = false; delegate = 0; hist_from_e = None; since_s = None }

(** val agent_read_perms : coq_Perms **)

let agent_read_perms =
  { read_inbound = true; read_body = true; vault = false; search = false;
    send = false; state_write = false; draft = true; ingest = false; dns =
    false; admin = false; delegate = 0; hist_from_e = None; since_s = None }
