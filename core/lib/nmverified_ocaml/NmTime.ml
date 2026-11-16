
(** val pow2 : int -> int **)

let rec pow2 k =
  (fun fO fS n -> if n=0 then fO () else fS (n-1))
    (fun _ -> Stdlib.Int.succ 0)
    (fun k' -> ( * ) (Stdlib.Int.succ (Stdlib.Int.succ 0)) (pow2 k'))
    k

(** val coq_GENESIS_TIME : int **)

let coq_GENESIS_TIME =
  ( + )
    (( * )
      (( + )
        (( * )
          (( + )
            (( * )
              (( + )
                (( * )
                  (( + )
                    (( * )
                      (( + )
                        (( * )
                          (( + )
                            (( * )
                              (( + )
                                (( * )
                                  (( + )
                                    (( * ) (Stdlib.Int.succ 0)
                                      (Stdlib.Int.succ (Stdlib.Int.succ
                                      (Stdlib.Int.succ (Stdlib.Int.succ
                                      (Stdlib.Int.succ (Stdlib.Int.succ
                                      (Stdlib.Int.succ (Stdlib.Int.succ
                                      (Stdlib.Int.succ (Stdlib.Int.succ
                                      0))))))))))) (Stdlib.Int.succ
                                    (Stdlib.Int.succ (Stdlib.Int.succ
                                    (Stdlib.Int.succ (Stdlib.Int.succ
                                    (Stdlib.Int.succ 0)))))))
                                  (Stdlib.Int.succ (Stdlib.Int.succ
                                  (Stdlib.Int.succ (Stdlib.Int.succ
                                  (Stdlib.Int.succ (Stdlib.Int.succ
                                  (Stdlib.Int.succ (Stdlib.Int.succ
                                  (Stdlib.Int.succ (Stdlib.Int.succ
                                  0))))))))))) 0) (Stdlib.Int.succ
                              (Stdlib.Int.succ (Stdlib.Int.succ
                              (Stdlib.Int.succ (Stdlib.Int.succ
                              (Stdlib.Int.succ (Stdlib.Int.succ
                              (Stdlib.Int.succ (Stdlib.Int.succ
                              (Stdlib.Int.succ 0))))))))))) (Stdlib.Int.succ
                            (Stdlib.Int.succ (Stdlib.Int.succ
                            (Stdlib.Int.succ (Stdlib.Int.succ
                            (Stdlib.Int.succ 0))))))) (Stdlib.Int.succ
                          (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
                          (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
                          (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
                          0))))))))))) (Stdlib.Int.succ (Stdlib.Int.succ
                        (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
                        (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
                        0))))))))) (Stdlib.Int.succ (Stdlib.Int.succ
                      (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
                      (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
                      (Stdlib.Int.succ (Stdlib.Int.succ 0)))))))))))
                    (Stdlib.Int.succ (Stdlib.Int.succ 0))) (Stdlib.Int.succ
                  (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
                  (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
                  (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
                  0))))))))))) (Stdlib.Int.succ (Stdlib.Int.succ
                (Stdlib.Int.succ (Stdlib.Int.succ 0))))) (Stdlib.Int.succ
              (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
              (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
              (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ 0)))))))))))
            0) (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
          (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
          (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ 0)))))))))))
        (Stdlib.Int.succ (Stdlib.Int.succ 0))) (Stdlib.Int.succ
      (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
      (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
      (Stdlib.Int.succ 0))))))))))) (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ 0)))

(** val coq_SECONDS_PER_SLOT : int **)

let coq_SECONDS_PER_SLOT =
  Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    0)))))))))))

(** val coq_SLOTS_PER_EPOCH : int **)

let coq_SLOTS_PER_EPOCH =
  Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    0)))))))))))))))))))))))))))))))

(** val coq_K_AGENT : int **)

let coq_K_AGENT =
  Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ 0)))))

(** val coq_AGENT_SPAN : int **)

let coq_AGENT_SPAN =
  Stdlib.Int.succ (Stdlib.Int.succ 0)

(** val coq_K_DEV : int **)

let coq_K_DEV =
  Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ 0))))))))))

(** val coq_K_VAULT : int **)

let coq_K_VAULT =
  Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    0)))))))))))))))

(** val coq_MAX_DEV : int **)

let coq_MAX_DEV =
  pow2 (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ 0))))))))))))))))))

(** val coq_MAX_INGEST : int **)

let coq_MAX_INGEST =
  pow2 (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ 0)))))))))))))

(** val coq_G_REV : int **)

let coq_G_REV =
  pow2 (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    0))))))))))))))))

(** val coq_G_PUB : int **)

let coq_G_PUB =
  pow2 (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    0))))))))))))))))

(** val coq_DELTA : int **)

let coq_DELTA =
  Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    0)))))))))))))))))))))))))))))))

(** val slot_at : int -> int **)

let slot_at unix =
  (fun a b -> if b = 0 then 0 else a / b)
    ((fun a b -> if b <= a then a - b else 0) unix coq_GENESIS_TIME)
    coq_SECONDS_PER_SLOT

(** val win : int -> int -> int **)

let win s k =
  (fun a b -> if b = 0 then 0 else a / b) s (pow2 k)

(** val expired : int -> int -> bool **)

let expired s not_after =
  (<=) not_after s

(** val align_down : int -> int -> int **)

let align_down t k =
  ( * ) ((fun a b -> if b = 0 then 0 else a / b) t (pow2 k)) (pow2 k)

(** val window_count : int -> int -> int -> int **)

let window_count k s not_after =
  ( + )
    ((fun a b -> if b <= a then a - b else 0)
      (win
        ((fun a b -> if b <= a then a - b else 0) not_after (Stdlib.Int.succ
          0)) k) (win s k)) (Stdlib.Int.succ 0)

(** val start_of : int -> int -> int **)

let start_of k w =
  ( * ) w (pow2 k)

(** val not_after_of : int -> int -> int **)

let not_after_of k w =
  ( * ) (( + ) w (Stdlib.Int.succ 0)) (pow2 k)

(** val lifetime_ok : int -> int -> int -> int -> bool **)

let lifetime_ok max_lifetime k w_first w_last =
  (<=)
    ((fun a b -> if b <= a then a - b else 0) (not_after_of k w_last)
      (start_of k w_first)) max_lifetime

(** val clamp : int -> int -> int -> int **)

let clamp lo hi x =
  if (<=) x lo then lo else if (<=) x hi then x else hi

(** val anchor_fresh_bound : int -> int **)

let anchor_fresh_bound k =
  clamp
    (pow2 (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
      (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
      0)))))))))
    (pow2 (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
      (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
      (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
      (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ 0))))))))))))))))
    (pow2 (( + ) k (Stdlib.Int.succ (Stdlib.Int.succ 0))))

(** val anchor_delta : int -> int -> int **)

let anchor_delta =
  (fun a b -> if b <= a then a - b else 0)

(** val anchor_fresh_b : int -> int -> int -> bool **)

let anchor_fresh_b k first_seen anchor_slot =
  (&&) ((<=) (anchor_delta first_seen anchor_slot) (anchor_fresh_bound k))
    ((<=) anchor_slot first_seen)

(** val anchor_not_future_b : int -> int -> bool **)

let anchor_not_future_b first_seen anchor_slot =
  (<=) anchor_slot first_seen
