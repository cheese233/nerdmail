(* NMC3 §8.1 byte-level Padmé framing — see padme.mli.

   `pad` builds `u32be n || payload`, then zero-fills to the class length
   computed by the extracted `NmPad.padded_frame_len`.  `unpad` reads the
   embedded length and validates the frame with `NmPad.frame_ok`, whose
   arithmetic also guarantees that the padding is strictly smaller than one
   Padmé size unit (so the frame cannot hide more data than the class allows);
   the remaining hand-written step is the all-zero tail check.

   `Bytes_util.u32_be` / `u32_be_at` are byte helpers, not cryptographic
   primitives; they are the only `Nmcore` code this module touches. *)

let pad (pt : string) : string =
  let n = String.length pt in
  let frame = Nmcore.Bytes_util.u32_be n ^ pt in
  let target = NmPad.padded_frame_len n in
  frame ^ String.make (target - String.length frame) '\000'

let unpad (frame : string) : (string, [> `Padding ]) result =
  let total = String.length frame in
  if total < 4 then Error `Padding
  else
    let n = Nmcore.Bytes_util.u32_be_at frame 0 in
    (* `frame_ok n total` checks total >= 4 + n, that total is exactly the
       Padmé class of (4 + n), and that the padding is below one size unit.
       It therefore rejects a wrong class length, a truncated frame and an
       embedded length that overruns the payload. *)
    if not (NmPad.frame_ok n total) then Error `Padding
    else begin
      let tail = String.sub frame (4 + n) (total - 4 - n) in
      if not (String.for_all (fun c -> c = '\000') tail) then Error `Padding
      else Ok (String.sub frame 4 n)
    end