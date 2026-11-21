
type entry = { prev : string; s : int; etype : int; h : string }

val prev : entry -> string

val s : entry -> int

val etype : entry -> int

val h : entry -> string

val link_ok : entry -> entry -> bool

val wf : entry list -> bool

val linkable : entry -> entry list -> bool

val append : entry -> entry list -> entry list

val head : entry list -> entry option

val head_hash : entry list -> string option

val max_slot : entry list -> int
