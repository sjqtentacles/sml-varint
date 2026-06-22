(* varint.sml

   Variable-length integer codecs. See varint.sig for the public contract and
   the references to the relevant specs (Protocol Buffers encoding guide and
   DWARF signed LEB128).

   Implementation notes:
     - All arithmetic is on `LargeInt.int`, which is arbitrary precision under
       both MLton and Poly/ML, so 64-bit magnitudes never overflow MLton's
       32-bit default `int`.
     - SML's `div`/`mod` round toward negative infinity with the sign of the
       divisor; since the divisor (128) is positive, `n mod 128` is always in
       0..127 and `n div 128` is an arithmetic (floor) shift right by 7 — which
       is exactly what signed LEB128 sign extension needs.
     - The unsigned core (`leb128`) is shared by `encodeUVarint`, `encodeVarint`
       (after the two's-complement fold), and `encodeZigzag`; `decodeUVarint`
       is likewise the shared decode used by the protobuf and zigzag paths, so
       the byte forms stay identical to sml-protobuf by construction. *)

structure Varint :> VARINT =
struct
  exception Varint of string

  (* 2^64: maps a negative protobuf varint to its unsigned two's-complement
     representation, matching protoc's treatment of negative int32/int64. *)
  val twoPow64 : LargeInt.int = 18446744073709551616

  (* ---- shared unsigned core ---- *)

  (* Encode a non-negative integer as base-128 LEB128 (LSB group first, high
     continuation bit on all but the last byte). *)
  fun leb128 (n : LargeInt.int) : string =
    let
      fun loop n acc =
        let
          val low  = LargeInt.toInt (n mod 128)
          val rest = n div 128
        in
          if rest = 0 then List.rev (Char.chr low :: acc)
          else loop rest (Char.chr (low + 128) :: acc)
        end
    in
      String.implode (loop n [])
    end

  fun encodeUVarint (n : LargeInt.int) : string =
    if n < 0 then raise Varint "encodeUVarint: negative argument"
    else leb128 n

  fun decodeUVarint (s : string) : (LargeInt.int * int) option =
    let
      val n = String.size s
      fun loop i mult acc =
        if i >= n then NONE
        else
          let
            val b    = Char.ord (String.sub (s, i))
            val acc' = acc + LargeInt.fromInt (b mod 128) * mult
          in
            if b < 128 then SOME (acc', i + 1)
            else loop (i + 1) (mult * 128) acc'
          end
    in
      if n = 0 then NONE else loop 0 1 0
    end

  (* ---- signed LEB128 (DWARF-style sign extension) ---- *)

  fun encodeSVarint (n : LargeInt.int) : string =
    let
      fun loop v acc =
        let
          val byte = LargeInt.toInt (v mod 128)   (* 0..127 *)
          val v'   = v div 128                     (* floor division = arith >> 7 *)
          val signBitSet = byte >= 64              (* bit 6 of this group *)
          val done = (v' = 0 andalso not signBitSet)
                     orelse (v' = ~1 andalso signBitSet)
        in
          if done then List.rev (Char.chr byte :: acc)
          else loop v' (Char.chr (byte + 128) :: acc)
        end
    in
      String.implode (loop n [])
    end

  fun decodeSVarint (s : string) : (LargeInt.int * int) option =
    let
      val n = String.size s
      fun loop i mult acc =
        if i >= n then NONE
        else
          let
            val b    = Char.ord (String.sub (s, i))
            val acc' = acc + LargeInt.fromInt (b mod 128) * mult
            val mult' = mult * 128
          in
            if b < 128 then
              (* sign-extend if bit 6 of the final group is set *)
              SOME (if b >= 64 then acc' - mult' else acc', i + 1)
            else loop (i + 1) mult' acc'
          end
    in
      if n = 0 then NONE else loop 0 1 0
    end

  (* ---- zigzag mapping (protobuf sint), consistent with sml-protobuf ---- *)

  fun zigzagEncode (n : LargeInt.int) : LargeInt.int =
    if n >= 0 then n * 2 else (~n) * 2 - 1
  fun zigzagDecode (u : LargeInt.int) : LargeInt.int =
    if u mod 2 = 0 then u div 2 else ~((u + 1) div 2)

  (* ---- Protocol Buffers varint (two's-complement negatives) ---- *)

  fun encodeVarint (n : LargeInt.int) : string =
    leb128 (if n < 0 then n + twoPow64 else n)
  val decodeVarint = decodeUVarint

  (* ---- protobuf sint32/sint64: zigzag then LEB128 ---- *)

  fun encodeZigzag (n : LargeInt.int) : string = leb128 (zigzagEncode n)
  fun decodeZigzag (s : string) : (LargeInt.int * int) option =
    case decodeUVarint s of
        NONE => NONE
      | SOME (u, used) => SOME (zigzagDecode u, used)

  (* ---- length-delimited framing ---- *)

  fun encodePrefixed (s : string) : string =
    leb128 (LargeInt.fromInt (String.size s)) ^ s

  fun decodePrefixed (s : string) : (string * int) option =
    case decodeUVarint s of
        NONE => NONE
      | SOME (len, used) =>
          let val len = LargeInt.toInt len
          in
            if len < 0 orelse used + len > String.size s then NONE
            else SOME (String.substring (s, used, len), used + len)
          end

  (* ---- incremental / stream decode ---- *)

  fun decodeUVarintAt (s : string, off : int) : (LargeInt.int * int) option =
    if off < 0 orelse off > String.size s then NONE
    else decodeUVarint (String.extract (s, off, NONE))

  fun decodeAllU (s : string) : LargeInt.int list option =
    let
      val n = String.size s
      fun loop i acc =
        if i >= n then SOME (List.rev acc)
        else
          case decodeUVarintAt (s, i) of
              NONE => NONE
            | SOME (v, used) => loop (i + used) (v :: acc)
    in
      loop 0 []
    end
end
