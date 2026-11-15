(* HMAC (FIPS 198-1 / RFC 2104) over the in-tree SHA-2 primitives.

   The construction is the standard one:

     HMAC(K, m) = H((K' xor opad) || H((K' xor ipad) || m))

   with K' the key hashed when longer than the block size and then right-padded
   with zeros to the block size, ipad = 0x36 repeated and opad = 0x5c repeated.
   The generic form is exported so the same construction can be re-used for
   other hashes; the two named functions are what §3.2 / §3.7 and RFC 5869
   need. *)

let block_size_sha256 = 64
let block_size_sha512 = 128

let hmac_generic ~(hash : string -> string) ~(block_size : int) ~(key : string)
    (msg : string) : string =
  let k = Bytes.make block_size '\000' in
  let key = if String.length key > block_size then hash key else key in
  Bytes.blit_string key 0 k 0 (String.length key);
  let ipad = Bytes.create block_size in
  let opad = Bytes.create block_size in
  for i = 0 to block_size - 1 do
    let b = Char.code (Bytes.unsafe_get k i) in
    Bytes.unsafe_set ipad i (Char.chr (b lxor 0x36));
    Bytes.unsafe_set opad i (Char.chr (b lxor 0x5c))
  done;
  (* The padded key is secret material; scrub the copy we made. *)
  Bytes.fill k 0 block_size '\000';
  let inner = hash (Bytes.unsafe_to_string ipad ^ msg) in
  let outer = hash (Bytes.unsafe_to_string opad ^ inner) in
  Bytes.fill ipad 0 block_size '\000';
  Bytes.fill opad 0 block_size '\000';
  outer

let hmac_sha256 ~key msg = hmac_generic ~hash:Sha256.digest ~block_size:block_size_sha256 ~key msg
let hmac_sha512 ~key msg = hmac_generic ~hash:Sha512.digest ~block_size:block_size_sha512 ~key msg