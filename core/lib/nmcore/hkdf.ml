(* HKDF (RFC 5869) with SHA-256, the KDF of spec §3.2.

     Ext( salt, IKM) = HMAC-SHA256(salt, IKM)
     Exp(PRK, info, L) = T(1) || T(2) || ... || T(N) truncated to L
     T(0) = "", T(i) = HMAC-SHA256(PRK, T(i-1) || info || byte(i))

   RFC 5869 says "if the salt is not provided, it is set to a string of
   HashLen zeros"; `derive`'s default salt and an explicitly empty salt both
   take that branch.  (HMAC with a 32-zero-byte key and HMAC with an empty key
   agree because HMAC right-pads the key to the block size; we still spell the
   HashLen-zeros rule out so the correspondence with the RFC is obvious.)

   `expand` enforces the RFC bound 1 <= L <= 255 * HashLen, and rejects L = 0
   as a caller error rather than returning an empty string. *)

let hash_len = 32
let max_out_len = 255 * hash_len
let zero_salt = String.make hash_len '\000'

let extract ~(salt : string) (ikm : string) : string =
  let salt = if String.length salt = 0 then zero_salt else salt in
  Hmac.hmac_sha256 ~key:salt ikm

let expand ~(prk : string) ~(info : string) (len : int) : (string, [> `Length ]) result =
  if len <= 0 || len > max_out_len then Error `Length
  else begin
    let blocks = (len + hash_len - 1) / hash_len in
    let buf = Buffer.create (blocks * hash_len) in
    let t = ref "" in
    for i = 1 to blocks do
      t := Hmac.hmac_sha256 ~key:prk (!t ^ info ^ String.make 1 (Char.chr i));
      Buffer.add_string buf !t
    done;
    let all = Buffer.contents buf in
    Ok (String.sub all 0 len)
  end

let derive ?(salt = "") ~(ikm : string) ~(info : string) (len : int)
    : (string, [> `Length ]) result =
  expand ~prk:(extract ~salt ikm) ~info len