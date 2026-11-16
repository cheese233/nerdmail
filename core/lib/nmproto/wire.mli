(** Shared strict-CBOR helpers for the P10 wire records (docs/INGEST.md).

    Every P10 record ({!Evidence}, {!Checkpoint}, {!Request}, {!Log}) freezes a
    canonical CBOR map with text keys.  These accessors reject unknown,
    duplicate or missing keys, insist on the declared value type, and treat an
    explicit CBOR [null] as an absent optional value.  The [err] argument is the
    caller's error constructor; it receives a fixed field name, never input
    bytes. *)

val ( let* ) : ('a, 'e) result -> ('a -> ('b, 'e) result) -> ('b, 'e) result

val find : string -> (Nmcbor.t * Nmcbor.t) list -> Nmcbor.t option
(** [find k kvs] is the value behind a text key. *)

val check_keys :
  err:(string -> 'e) ->
  required:string list ->
  optional:string list ->
  (Nmcbor.t * Nmcbor.t) list ->
  (unit, 'e) result
(** Exactly the required keys and nothing outside required ∪ optional. *)

val get_int : err:(string -> 'e) -> (Nmcbor.t * Nmcbor.t) list -> string -> (int, 'e) result
val get_bytes :
  err:(string -> 'e) -> (Nmcbor.t * Nmcbor.t) list -> string -> (string, 'e) result
val get_text :
  err:(string -> 'e) -> (Nmcbor.t * Nmcbor.t) list -> string -> (string, 'e) result
val get_bool :
  err:(string -> 'e) -> (Nmcbor.t * Nmcbor.t) list -> string -> (bool, 'e) result
val get_map :
  err:(string -> 'e) ->
  (Nmcbor.t * Nmcbor.t) list ->
  string ->
  ((Nmcbor.t * Nmcbor.t) list, 'e) result
val get_opt_int :
  err:(string -> 'e) -> (Nmcbor.t * Nmcbor.t) list -> string -> (int option, 'e) result
val get_opt_bytes :
  err:(string -> 'e) -> (Nmcbor.t * Nmcbor.t) list -> string -> (string option, 'e) result
val get_text_list :
  err:(string -> 'e) -> (Nmcbor.t * Nmcbor.t) list -> string -> (string list, 'e) result
val get_bytes_list :
  err:(string -> 'e) -> (Nmcbor.t * Nmcbor.t) list -> string -> (string list, 'e) result
val get_map_list :
  err:(string -> 'e) ->
  (Nmcbor.t * Nmcbor.t) list ->
  string ->
  ((Nmcbor.t * Nmcbor.t) list list, 'e) result

(** {2 Encoder conveniences} *)

val text_list : string list -> Nmcbor.t
val bytes_list : string list -> Nmcbor.t
val map_of : (string * Nmcbor.t) list -> Nmcbor.t
val opt_field : string -> ('a -> Nmcbor.t) -> 'a option -> (string * Nmcbor.t) list
val null_field : string -> ('a -> Nmcbor.t) -> 'a option -> (string * Nmcbor.t) list
