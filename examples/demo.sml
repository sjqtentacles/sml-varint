(* demo.sml - encode a handful of integers with each varint codec, printing the
   resulting bytes in hex, then decode a packed multi-value stream to show
   incremental decoding. Deterministic: same bytes out on every run/compiler. *)

fun hex s =
  String.concatWith " "
    (List.map
       (fn c =>
          let val h = Int.fmt StringCvt.HEX (Char.ord c)
          in (if String.size h < 2 then "0" else "") ^ h end)
       (String.explode s))

fun pad w s = if String.size s >= w then s else s ^ String.implode (List.tabulate (w - String.size s, fn _ => #" "))

fun showLI (n : LargeInt.int) = LargeInt.toString n

val () = print "unsigned LEB128 (encodeUVarint):\n"
val () =
  List.app
    (fn n => print ("  " ^ pad 12 (showLI n) ^ "= " ^ hex (Varint.encodeUVarint n) ^ "\n"))
    [0, 1, 127, 128, 300, 16384, 4294967296]

val () = print "signed LEB128 (encodeSVarint):\n"
val () =
  List.app
    (fn n => print ("  " ^ pad 12 (showLI n) ^ "= " ^ hex (Varint.encodeSVarint n) ^ "\n"))
    [0, ~1, 63, 64, ~64, ~128]

val () = print "zigzag + LEB128 (encodeZigzag, protobuf sint):\n"
val () =
  List.app
    (fn n => print ("  " ^ pad 12 (showLI n) ^ "= " ^ hex (Varint.encodeZigzag n) ^ "\n"))
    [0, ~1, 1, ~2, 2147483647, ~2147483648]

val () = print "protobuf varint, two's-complement (encodeVarint ~1):\n"
val () = print ("  " ^ pad 12 "~1" ^ "= " ^ hex (Varint.encodeVarint ~1) ^ "\n")

val () = print "stream decode (decodeAllU of a packed stream):\n"
val stream = String.concat (List.map Varint.encodeUVarint [1, 300, 128, 16384])
val () = print ("  bytes  = " ^ hex stream ^ "\n")
val () =
  case Varint.decodeAllU stream of
      SOME vs => print ("  values = [" ^ String.concatWith ", " (List.map showLI vs) ^ "]\n")
    | NONE => print "  values = <truncated>\n"
