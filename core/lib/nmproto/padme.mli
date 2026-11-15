(** The byte-level Padmé frame of NMC3 §8.1.

    All length arithmetic -- the class function, the padded size, the frame
    validity predicate and the unpadded length -- is the extracted Coq module
    {!NmPad}; this module only turns those integers into bytes.  §8.2 says the
    plaintext is padded "to a length class", and §8.1 fixes the frame as

    {v  u32be (true_length) || payload || zero padding  v}

    so the encrypted chunk stream hides the true length: every object in the
    same class has the same ciphertext length.

    {2 The trusted gap}

    Two tiny byte-level steps are hand-written and are the only part of Padmé
    not covered by the Coq model: writing the four-byte big-endian length and
    zero-filling to {!NmPad.padded_frame_len}, plus the symmetric read-back and
    the all-zero tail check.  The class arithmetic, the frame acceptance
    predicate ([frame_ok]) and the length recovery ([unpadded_len]) all come
    from the extracted module, and the test suite pins the hand-written steps
    against an independent transcription for a dense length range. *)

val pad : string -> string
(** [pad pt] is the padded frame.  Its length is exactly
    [NmPad.padded_frame_len (String.length pt)] (>= 4, always). *)

val unpad : string -> (string, [> `Padding ]) result
(** [unpad frame] accepts only a frame whose total length is in the Padmé class
    of the embedded [u32be] length, whose tail is all zero and whose embedded
    length is consistent with that total length.  Every rejection is
    [Error `Padding`]; no failure value carries frame bytes. *)