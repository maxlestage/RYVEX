datatype 'a tree = Leaf | Node of 'a tree * 'a * 'a tree
fun insert (Leaf, x) = Node (Leaf, x, Leaf)
  | insert (t as Node (l, y, r), x) = if x < y then Node (insert (l, x), y, r) else if x > y then Node (l, y, insert (r, x)) else t
fun fold f a Leaf = a | fold f a (Node (l, x, r)) = fold f (f (x, fold f a l)) r
val t = List.foldl (fn (x, t) => insert (t, x)) Leaf (List.tabulate (2000, fn i => (i * 7919) mod 10007))
val () = print (Int.toString (fold (op +) 0 t) ^ "\n")
fun fact 0 = 1 : IntInf.int | fact n = IntInf.fromInt n * fact (n - 1)
val () = print (IntInf.toString (fact 40) ^ "\n")
exception Bad of string
val () = (raise Bad "x") handle Bad s => print ("caught " ^ s ^ "\n")
val () = (ignore (valOf (Int.maxInt) + 1); print "no\n") handle Overflow => print "overflow\n"
fun loop (i, s) = if i = 0 then s else loop (i - 1, s + 1.0 / real i)
val () = print (Real.fmt (StringCvt.FIX (SOME 6)) (loop (100000, 0.0)) ^ "\n")
val () = print (String.concatWith "," (map Int.toString (List.filter (fn x => x mod 3 = 0) (List.tabulate (20, fn x => x * x)))) ^ "\n")
