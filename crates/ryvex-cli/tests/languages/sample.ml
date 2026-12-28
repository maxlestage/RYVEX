type 'a tree = Leaf | Node of 'a tree * 'a * 'a tree
let rec insert t x = match t with Leaf -> Node (Leaf, x, Leaf) | Node (l, y, r) -> if x < y then Node (insert l x, y, r) else if x > y then Node (l, y, insert r x) else t
let rec fold f a = function Leaf -> a | Node (l, x, r) -> fold f (f (fold f a l) x) r
exception Bad of string
class shape s = object method area : float = s *. s end
class circle r = object inherit shape r as super method! area = 3.14159 *. super#area end
module M = Map.Make (String)
let () =
  let t = List.fold_left insert Leaf (List.init 2000 (fun i -> (i * 7919) mod 10007)) in
  Printf.printf "%d\n" (fold (+) 0 t);
  Printf.printf "%.4f %.4f\n" (new shape 2.0)#area (new circle 1.5)#area;
  (try raise (Bad "x") with Bad s -> print_endline ("caught " ^ s));
  let m = List.fold_left (fun m w -> M.update w (function None -> Some 1 | Some n -> Some (n + 1)) m) M.empty ["a"; "b"; "a"] in
  M.iter (Printf.printf "%s=%d ") m; print_newline ();
  (try ignore (List.nth [1] 5) with Failure s -> print_endline s);
  (try ignore ([|1|].(Sys.opaque_identity 3)) with Invalid_argument s -> print_endline s);
  Printf.printf "%Ld %d\n" (Int64.mul 3000000000L 3L) (max_int);
  let rec sum i s = if i = 0 then s else sum (i - 1) (s +. 1. /. float i) in Printf.printf "%.6f\n" (sum 100000 0.)
