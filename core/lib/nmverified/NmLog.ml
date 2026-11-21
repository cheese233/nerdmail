
type entry = { prev : string; s : int; etype : int; h : string }

(** val prev : entry -> string **)

let prev e =
  e.prev

(** val s : entry -> int **)

let s e =
  e.s

(** val etype : entry -> int **)

let etype e =
  e.etype

(** val h : entry -> string **)

let h e =
  e.h

(** val link_ok : entry -> entry -> bool **)

let link_ok e1 e2 =
  (&&) ((=) e1.prev e2.h) ((<=) e2.s e1.s)

(** val wf : entry list -> bool **)

let rec wf = function
| [] -> true
| e1 :: l' ->
  (match l' with
   | [] -> true
   | e2 :: _ -> (&&) (link_ok e1 e2) (wf l'))

(** val linkable : entry -> entry list -> bool **)

let linkable e = function
| [] -> true
| e' :: _ -> link_ok e e'

(** val append : entry -> entry list -> entry list **)

let append e l =
  e :: l

(** val head : entry list -> entry option **)

let head = function
| [] -> None
| e :: _ -> Some e

(** val head_hash : entry list -> string option **)

let head_hash = function
| [] -> None
| e :: _ -> Some e.h

(** val max_slot : entry list -> int **)

let rec max_slot = function
| [] -> 0
| e :: rest -> Stdlib.max e.s (max_slot rest)
