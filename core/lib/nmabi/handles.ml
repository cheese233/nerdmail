(* The §3.3 handle table.

   Every handle is a slot in a per-instance table and binds a [kind] and a
   [usage].  Handles are monotone: the id counter only ever grows, a dropped id
   is never reissued, and a stale id produces [ERR_USAGE] instead of touching a
   different key.  [drop] zeroizes the mutable secret material it holds.

   {2 Zeroization}

   OCaml strings are immutable and may be copied by the runtime, so a value
   that entered the ABI as a [string] cannot be reliably wiped.  The table
   therefore stores its own mutable [bytes] copies for every secret and wipes
   those on [drop].  The expanded mKEM record ([Nmcore.Mkem.secret_key]) is
   stored as returned by the primitive; its seed is additionally kept as a
   wipeable [bytes] and wiped.  This is §17's "best effort" discipline, stated
   plainly in docs/ABI.md rather than overclaimed. *)

type secret =
  | Aead_key of int * Bytes.t (* suite, 32-byte key *)
  | Hmac_key of Bytes.t
  | Kem_secret of {
      rho : string;
      rho_id : string;
      sk : Nmcore.Mkem.secret_key;
      seed : Bytes.t; (* wipeable copy of [sk.seed] *)
    }
  | Ed_seed of { seed : Bytes.t; pub : string }
  | Rsa_material of Bytes.t (* never created: the legacy group is deferred *)

type entry = {
  id : Types.handle;
  kind : Types.kind;
  usage : Types.usage;
  secret : secret;
}

type slot = Empty | Live of entry

type t = {
  mutable slots : slot array;
  mutable next_id : int;
  mutable live : int;
}

let create () = { slots = [||]; next_id = 1; live = 0 }

let length t = t.live

let ensure t id =
  let len = Array.length t.slots in
  if id > len then begin
    let target = ref (max 8 len) in
    while !target < id do
      target := 2 * !target
    done;
    let grown = Array.make !target Empty in
    Array.blit t.slots 0 grown 0 len;
    t.slots <- grown
  end

let wipe b = Nmcore.Bytes_util.zeroize b

let wipe_secret = function
  | Aead_key (_, b) -> wipe b
  | Hmac_key b -> wipe b
  | Kem_secret k -> wipe k.seed
  | Ed_seed e -> wipe e.seed
  | Rsa_material b -> wipe b

let add t ~kind ~usage secret =
  let id = t.next_id in
  t.next_id <- id + 1;
  ensure t id;
  t.slots.(id - 1) <- Live { id; kind; usage; secret };
  t.live <- t.live + 1;
  id

let find t id =
  if id < 1 || id > Array.length t.slots then Stdlib.Error Types.Err_usage
  else
    match t.slots.(id - 1) with
    | Empty -> Stdlib.Error Types.Err_usage
    | Live entry -> Stdlib.Ok entry

let check_usage t id usage =
  match find t id with
  | Stdlib.Error e -> Stdlib.Error e
  | Stdlib.Ok entry ->
      if entry.usage = usage then Stdlib.Ok entry
      else Stdlib.Error Types.Err_usage

let require t ~id ~kind ~usages =
  match find t id with
  | Stdlib.Error e -> Stdlib.Error e
  | Stdlib.Ok entry ->
      if entry.kind <> kind then Stdlib.Error Types.Err_usage
      else if List.mem entry.usage usages then Stdlib.Ok entry
      else Stdlib.Error Types.Err_usage

let drop t id =
  if id >= 1 && id <= Array.length t.slots then
    match t.slots.(id - 1) with
    | Empty -> ()
    | Live entry ->
        wipe_secret entry.secret;
        t.slots.(id - 1) <- Empty;
        t.live <- t.live - 1

let clear t =
  Array.iteri
    (fun i slot ->
      match slot with
      | Empty -> ()
      | Live entry ->
          wipe_secret entry.secret;
          t.slots.(i) <- Empty)
    t.slots;
  t.live <- 0