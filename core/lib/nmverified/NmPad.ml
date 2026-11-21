open NmTime

(** val nlog2_iter : int -> int -> int -> int **)

let rec nlog2_iter n k fuel =
  (fun fO fS n -> if n=0 then fO () else fS (n-1))
    (fun _ -> k)
    (fun f ->
    if (<) n (pow2 (Stdlib.Int.succ k))
    then k
    else nlog2_iter n (Stdlib.Int.succ k) f)
    fuel

(** val nlog2 : int -> int **)

let nlog2 n =
  nlog2_iter n 0 n

(** val padme_E : int -> int **)

let padme_E =
  nlog2

(** val padme_S : int -> int **)

let padme_S n =
  ( + ) (nlog2 (nlog2 n)) (Stdlib.Int.succ 0)

(** val padme_last : int -> int **)

let padme_last n =
  (fun a b -> if b <= a then a - b else 0) (nlog2 n)
    (( + ) (nlog2 (nlog2 n)) (Stdlib.Int.succ 0))

(** val padme_size : int -> int **)

let padme_size n =
  pow2 (padme_last n)

(** val padme_mask : int -> int **)

let padme_mask n =
  (fun a b -> if b <= a then a - b else 0) (padme_size n) (Stdlib.Int.succ 0)

(** val padme_padded : int -> int **)

let padme_padded n =
  ( * )
    ((fun a b -> if b = 0 then 0 else a / b) (( + ) n (padme_mask n))
      (padme_size n)) (padme_size n)

(** val padme_len : int -> int **)

let padme_len n =
  (fun fO fS n -> if n=0 then fO () else fS (n-1))
    (fun _ -> 0)
    (fun n0 ->
    (fun fO fS n -> if n=0 then fO () else fS (n-1))
      (fun _ -> Stdlib.Int.succ 0)
      (fun _ -> padme_padded n)
      n0)
    n

(** val frame_len : int -> int **)

let frame_len n =
  ( + ) (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
    0)))) n

(** val padded_frame_len : int -> int **)

let padded_frame_len n =
  padme_len (frame_len n)

(** val frame_ok : int -> int -> bool **)

let frame_ok n pf =
  (&&) ((&&) ((<=) (frame_len n) pf) ((=) pf (padme_len (frame_len n))))
    ((<) ((fun a b -> if b <= a then a - b else 0) pf (frame_len n))
      (padme_size (frame_len n)))

(** val unpadded_len : int -> int option **)

let unpadded_len pf =
  if (<) pf (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ
       (Stdlib.Int.succ 0))))
  then None
  else let n =
         (fun a b -> if b <= a then a - b else 0) pf (Stdlib.Int.succ
           (Stdlib.Int.succ (Stdlib.Int.succ (Stdlib.Int.succ 0))))
       in
       if frame_ok n pf then Some n else None
