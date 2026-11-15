(** RFC 6962 Merkle tree of the certificate window chain (spec §6.2).

    [leaf_w = SHA-256(0x00 || u64be(w) || pk_w)] with a fixed 1186-byte
    [pk_w]; [node = SHA-256(0x01 || left || right)]; [MTH([]) = SHA-256("")];
    [MTH] splits at the largest power of two below the length.  The layout and
    the golden vector are frozen in docs/CERTS.md §5. *)

val pk_len : int
(** 1186, the mKEM public key size (docs/MKEM.md §1). *)

val leaf_hash : w:int -> string -> string
(** [leaf_hash ~w pk].  The window number is part of the leaf, so the same key
    at a different window is a different leaf. *)

val node_hash : string -> string -> string

val empty_root : string
(** SHA-256(""), the RFC 6962 empty tree root. *)

val mth : string list -> string
(** The RFC 6962 Merkle tree hash of a leaf list. *)

val audit_path : int -> string list -> string list
(** [audit_path index leaves], bottom-up.  Raises [Invalid_argument] when
    [index] is outside the list. *)

val verify_inclusion :
  leaf:string -> index:int -> size:int -> root:string -> path:string list -> bool
(** RFC 6962 §2.1.1; [false] for any inconsistency, including a wrong path
    length (too short or too long).  Never raises. *)

val pk_root_of_pks : w_first:int -> string list -> string
(** [MTH] of the leaves for consecutive windows [w_first ..].  Raises
    [Invalid_argument] for a public key that is not 1186 bytes. *)