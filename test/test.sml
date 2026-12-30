(* Tests for sml-varint: LEB128 (unsigned + signed), zigzag, protobuf varints,
   length-prefixed framing, and incremental/stream decoding.

   Byte vectors are written as integer lists (one octet per element) and
   compared as strings. The LEB128 / protobuf vectors are the canonical ones
   from the Protocol Buffers encoding guide
   (https://protobuf.dev/programming-guides/encoding/) and the DWARF signed
   LEB128 examples; they are byte-identical to sml-protobuf's
   Protobuf.encodeVarint/decodeVarint. *)

structure Tests =
struct
  open Harness
  open Varint

  (* Build a byte string from a list of 0..255 integers. *)
  fun bytes (xs : int list) : string = String.implode (List.map Char.chr xs)

  (* Compare two LargeInt values via boolean equality with a readable label. *)
  fun eqLI name (e : LargeInt.int, a : LargeInt.int) =
    check (name ^ " (" ^ LargeInt.toString e ^ " = " ^ LargeInt.toString a ^ ")") (e = a)

  (* Deterministic, overflow-safe LCG (constants stay within 32-bit int, like
     MLton's default) producing seeds for round-trip fuzzing; magnitude spread
     is then done in arbitrary-precision LargeInt. *)
  fun lcg seed = (seed * 75 + 74) mod 65537

  fun runAll () =
    let
      (* ---- LEB128 unsigned: byte-exact encode (boundaries) ---- *)
      val () = section "encodeUVarint (byte-exact)"
      val () = checkString "0"        (bytes [0x00],                          encodeUVarint 0)
      val () = checkString "1"        (bytes [0x01],                          encodeUVarint 1)
      val () = checkString "127"      (bytes [0x7f],                          encodeUVarint 127)
      val () = checkString "128"      (bytes [0x80, 0x01],                    encodeUVarint 128)
      val () = checkString "150"      (bytes [0x96, 0x01],                    encodeUVarint 150)
      val () = checkString "300"      (bytes [0xac, 0x02],                    encodeUVarint 300)
      val () = checkString "16383"    (bytes [0xff, 0x7f],                    encodeUVarint 16383)
      val () = checkString "16384"    (bytes [0x80, 0x80, 0x01],              encodeUVarint 16384)
      val () = checkString "624485"   (bytes [0xe5, 0x8e, 0x26],              encodeUVarint 624485)
      val () = checkString "2^32"     (bytes [0x80, 0x80, 0x80, 0x80, 0x10],  encodeUVarint 4294967296)
      val () = checkRaises "negative -> raises Varint" (fn () => encodeUVarint ~1)

      (* ---- LEB128 unsigned: decode + bytes consumed ---- *)
      val () = section "decodeUVarint (value, bytes consumed)"
      val () = check "0 -> (0,1)"       (decodeUVarint (bytes [0x00]) = SOME (0, 1))
      val () = check "1 -> (1,1)"       (decodeUVarint (bytes [0x01]) = SOME (1, 1))
      val () = check "127 -> (127,1)"   (decodeUVarint (bytes [0x7f]) = SOME (127, 1))
      val () = check "128 -> (128,2)"   (decodeUVarint (bytes [0x80, 0x01]) = SOME (128, 2))
      val () = check "300 -> (300,2)"   (decodeUVarint (bytes [0xac, 0x02]) = SOME (300, 2))
      val () = check "16383 -> (16383,2)" (decodeUVarint (bytes [0xff, 0x7f]) = SOME (16383, 2))
      val () = check "16384 -> (16384,3)" (decodeUVarint (bytes [0x80, 0x80, 0x01]) = SOME (16384, 3))
      val () = check "2^32 -> (2^32,5)" (decodeUVarint (bytes [0x80,0x80,0x80,0x80,0x10]) = SOME (4294967296, 5))
      val () = check "trailing bytes ignored, reports consumed"
                 (decodeUVarint (bytes [0x96, 0x01, 0xff, 0xff]) = SOME (150, 2))

      (* ---- LEB128 unsigned: truncated input -> NONE ---- *)
      val () = section "decodeUVarint truncated -> NONE"
      val () = check "empty -> NONE"               (decodeUVarint "" = NONE)
      val () = check "lone continuation -> NONE"   (decodeUVarint (bytes [0x80]) = NONE)
      val () = check "two continuations -> NONE"   (decodeUVarint (bytes [0x80, 0x80]) = NONE)
      val () = check "missing final group -> NONE" (decodeUVarint (bytes [0xac]) = NONE)

      (* ---- signed LEB128 (DWARF): byte-exact ---- *)
      val () = section "encodeSVarint (byte-exact, DWARF sign extension)"
      val () = checkString "0"    (bytes [0x00],        encodeSVarint 0)
      val () = checkString "1"    (bytes [0x01],        encodeSVarint 1)
      val () = checkString "~1"   (bytes [0x7f],        encodeSVarint ~1)
      val () = checkString "63"   (bytes [0x3f],        encodeSVarint 63)
      val () = checkString "64"   (bytes [0xc0, 0x00],  encodeSVarint 64)
      val () = checkString "~64"  (bytes [0x40],        encodeSVarint ~64)
      val () = checkString "~65"  (bytes [0xbf, 0x7f],  encodeSVarint ~65)
      val () = checkString "128"  (bytes [0x80, 0x01],  encodeSVarint 128)
      val () = checkString "~128" (bytes [0x80, 0x7f],  encodeSVarint ~128)

      val () = section "decodeSVarint"
      val () = check "0x7f -> (~1,1)"      (decodeSVarint (bytes [0x7f]) = SOME (~1, 1))
      val () = check "0x40 -> (~64,1)"     (decodeSVarint (bytes [0x40]) = SOME (~64, 1))
      val () = check "[0xbf,0x7f] -> ~65"  (decodeSVarint (bytes [0xbf, 0x7f]) = SOME (~65, 2))
      val () = check "[0x80,0x7f] -> ~128" (decodeSVarint (bytes [0x80, 0x7f]) = SOME (~128, 2))
      val () = check "[0xc0,0x00] -> 64"   (decodeSVarint (bytes [0xc0, 0x00]) = SOME (64, 2))
      val () = check "empty -> NONE"       (decodeSVarint "" = NONE)
      val () = check "truncated -> NONE"   (decodeSVarint (bytes [0x80]) = NONE)

      (* ---- zigzag mapping (consistent with sml-protobuf) ---- *)
      val () = section "zigzagEncode / zigzagDecode (golden pairs)"
      val () = eqLI "enc 0"   (0,          zigzagEncode 0)
      val () = eqLI "enc ~1"  (1,          zigzagEncode ~1)
      val () = eqLI "enc 1"   (2,          zigzagEncode 1)
      val () = eqLI "enc ~2"  (3,          zigzagEncode ~2)
      val () = eqLI "enc 2"   (4,          zigzagEncode 2)
      val () = eqLI "enc 2147483647"  (4294967294, zigzagEncode 2147483647)
      val () = eqLI "enc ~2147483648" (4294967295, zigzagEncode ~2147483648)
      val () = eqLI "dec 0"   (0,   zigzagDecode 0)
      val () = eqLI "dec 1"   (~1,  zigzagDecode 1)
      val () = eqLI "dec 2"   (1,   zigzagDecode 2)
      val () = eqLI "dec 3"   (~2,  zigzagDecode 3)
      val () = eqLI "dec 4294967294"  (2147483647,  zigzagDecode 4294967294)
      val () = eqLI "dec 4294967295"  (~2147483648, zigzagDecode 4294967295)

      (* ---- protobuf varint: two's-complement negatives, sml-protobuf parity ---- *)
      val () = section "encodeVarint / decodeVarint (protobuf parity)"
      val () = checkString "300"  (bytes [0xac, 0x02], encodeVarint 300)
      val () = checkString "150"  (bytes [0x96, 0x01], encodeVarint 150)
      val () = checkString "~1 (10 bytes, two's complement)"
                 (bytes [0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x01], encodeVarint ~1)
      val () = check "decode ~1 form -> unsigned 2^64-1"
                 (decodeVarint (bytes [0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x01])
                    = SOME (18446744073709551615, 10))
      val () = check "decodeVarint roundtrip ~1"
                 (decodeVarint (encodeVarint ~1) = SOME (18446744073709551615, 10))

      (* ---- zigzag then LEB128 (protobuf sint32/sint64) ---- *)
      val () = section "encodeZigzag / decodeZigzag"
      val () = checkString "0"   (bytes [0x00],       encodeZigzag 0)
      val () = checkString "~1"  (bytes [0x01],       encodeZigzag ~1)
      val () = checkString "1"   (bytes [0x02],       encodeZigzag 1)
      val () = checkString "~2"  (bytes [0x03],       encodeZigzag ~2)
      val () = check "decodeZigzag ~1" (decodeZigzag (bytes [0x01]) = SOME (~1, 1))
      val () = check "decodeZigzag ~2" (decodeZigzag (bytes [0x03]) = SOME (~2, 1))

      (* ---- length-prefixed framing ---- *)
      val () = section "encodePrefixed / decodePrefixed"
      val () = checkString "prefix \"abc\"" (bytes [0x03, 0x61, 0x62, 0x63], encodePrefixed "abc")
      val () = checkString "prefix \"\""    (bytes [0x00],                  encodePrefixed "")
      val () = check "decode \"abc\" frame"
                 (decodePrefixed (bytes [0x03, 0x61, 0x62, 0x63]) = SOME ("abc", 4))
      val () = check "decode reports total consumed, ignores trailing"
                 (decodePrefixed (bytes [0x03, 0x61, 0x62, 0x63, 0x99]) = SOME ("abc", 4))
      val () = check "decode empty frame" (decodePrefixed (bytes [0x00]) = SOME ("", 1))
      val () = check "truncated payload -> NONE"
                 (decodePrefixed (bytes [0x05, 0x61, 0x62]) = NONE)
      val () = check "missing length -> NONE" (decodePrefixed "" = NONE)
      (* round-trip on a 200-byte payload (length needs a 2-byte varint) *)
      val big = String.implode (List.tabulate (200, fn i => Char.chr (i mod 256)))
      val () = check "prefix round-trip 200 bytes"
                 (decodePrefixed (encodePrefixed big) = SOME (big, 2 + 200))

      (* a length no string can hold is truncated input, not Overflow *)
      fun frame s = (case decodePrefixed s of NONE => "NONE" | SOME _ => "SOME")
                    handle _ => "raised"
      val () = checkString "length 2^31-1 -> NONE"
                 ("NONE", frame (bytes [0xff,0xff,0xff,0xff,0x07]))
      val () = checkString "length 2^31 -> NONE"
                 ("NONE", frame (bytes [0x80,0x80,0x80,0x80,0x08]))
      val () = checkString "length 2^64-1 -> NONE"
                 ("NONE", frame (bytes [0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x01]))
      val () = checkString "length one more than the payload -> NONE"
                 ("NONE", frame (bytes [0x02, 0x61]))

      (* ---- the 64-bit limits of the protobuf forms ---- *)
      val () = section "64-bit limits"
      fun raisesVarint f = (ignore (f ()); false) handle Varint _ => true
      val ff9 = [0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff]
      val () = checkString "encodeVarint ~2^63"
                 (bytes [0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x01],
                  encodeVarint ~9223372036854775808)
      val () = checkString "encodeVarint 2^64-1"
                 (bytes (ff9 @ [0x01]), encodeVarint 18446744073709551615)
      val () = check "encodeVarint ~2^63-1 raises"
                 (raisesVarint (fn () => encodeVarint ~9223372036854775809))
      val () = check "encodeVarint 2^64 raises"
                 (raisesVarint (fn () => encodeVarint 18446744073709551616))
      val () = checkString "encodeZigzag ~2^63"
                 (bytes (ff9 @ [0x01]), encodeZigzag ~9223372036854775808)
      val () = check "decodeZigzag 2^64-1 form"
                 (decodeZigzag (bytes (ff9 @ [0x01])) = SOME (~9223372036854775808, 10))
      val () = check "encodeZigzag ~2^63-1 raises"
                 (raisesVarint (fn () => encodeZigzag ~9223372036854775809))
      val () = check "encodeZigzag 2^63 raises"
                 (raisesVarint (fn () => encodeZigzag 9223372036854775808))
      val () = check "decodeVarint tenth byte 2 -> NONE"
                 (decodeVarint (bytes (ff9 @ [0x02])) = NONE)
      val () = check "decodeVarint 11 bytes -> NONE"
                 (decodeVarint (bytes (ff9 @ [0xff, 0x7f])) = NONE)
      val () = check "decodeVarint 11 bytes of zero groups -> NONE"
                 (decodeVarint (bytes (List.tabulate (10, fn _ => 0x80) @ [0x00])) = NONE)
      val () = check "decodeZigzag 11 bytes -> NONE"
                 (decodeZigzag (bytes (ff9 @ [0xff, 0x7f])) = NONE)
      val () = check "decodeUVarint stays unbounded"
                 (decodeUVarint (bytes (ff9 @ [0xff, 0x7f])) = SOME (151115727451828646838271, 11))
      (* used to loop until memory ran out, so it comes last *)
      val () = check "encodeVarint ~2^64-1 raises"
                 (raisesVarint (fn () => encodeVarint ~18446744073709551617))

      (* ---- incremental / multi-value stream decode ---- *)
      val () = section "decodeUVarintAt / decodeAllU (stream)"
      val stream = String.concat
                     [encodeUVarint 1, encodeUVarint 300, encodeUVarint 128, encodeUVarint 16384]
      val () = check "decodeUVarintAt offset 0" (decodeUVarintAt (stream, 0) = SOME (1, 1))
      val () = check "decodeUVarintAt offset 1" (decodeUVarintAt (stream, 1) = SOME (300, 2))
      val () = check "decodeUVarintAt offset 3" (decodeUVarintAt (stream, 3) = SOME (128, 2))
      val () = check "decodeAllU multi-value"
                 (decodeAllU stream = SOME [1, 300, 128, 16384])
      val () = check "decodeAllU empty -> SOME []" (decodeAllU "" = SOME [])
      val () = check "decodeAllU truncated trailing -> NONE"
                 (decodeAllU (stream ^ bytes [0x80]) = NONE)
      val () = check "decodeUVarintAt past end -> NONE"
                 (decodeUVarintAt (stream, String.size stream + 1) = NONE)

      (* ---- round-trip fuzz (deterministic, dual-compiler) ---- *)
      val () = section "round-trip fuzz (deterministic)"
      val seeds =
        let
          fun go (_, 0, acc) = List.rev acc
            | go (s, k, acc) = let val s' = lcg s in go (s', k - 1, s' :: acc) end
        in go (1, 400, []) end
      (* Spread seeds (0..65536) across a wide magnitude range in LargeInt so
         the values exercise multi-byte varints without any 32-bit overflow. *)
      fun toLarge (s : int) : LargeInt.int = LargeInt.fromInt s
      val nonneg = List.map (fn s => toLarge s * toLarge s * 31 + toLarge s) seeds
      val signed = List.map (fn s => (toLarge s - 32768) * 100003) seeds
      val () = check "encodeUVarint/decodeUVarint round-trips"
                 (List.all (fn v => decodeUVarint (encodeUVarint v) = SOME (v, String.size (encodeUVarint v))) nonneg)
      val () = check "encodeSVarint/decodeSVarint round-trips (signed)"
                 (List.all (fn v => decodeSVarint (encodeSVarint v) = SOME (v, String.size (encodeSVarint v))) signed)
      val () = check "zigzag round-trips (signed)"
                 (List.all (fn v => zigzagDecode (zigzagEncode v) = v) signed)
      val () = check "encodeZigzag/decodeZigzag round-trips (signed)"
                 (List.all (fn v => decodeZigzag (encodeZigzag v) = SOME (v, String.size (encodeZigzag v))) signed)
      val () = check "encodeVarint/decodeVarint round-trips (non-negative)"
                 (List.all (fn v => decodeVarint (encodeVarint v) = SOME (v, String.size (encodeVarint v))) nonneg)
      (* very large 64-bit magnitudes survive (no MLton 32-bit overflow) *)
      val big64 : LargeInt.int list =
        [9223372036854775807, 18446744073709551615, 4294967295, 1099511627776]
      val () = check "uvarint round-trips at 64-bit magnitudes"
                 (List.all (fn v => decodeUVarint (encodeUVarint v) = SOME (v, String.size (encodeUVarint v))) big64)

      (* ---- Properties (sml-check) ----
         decode-of-encode is the central law for every codec here: for any
         value, decoding what we just encoded must return the original
         value (and, where applicable, the exact byte count). The fixed
         vectors above only cover a handful of hand-picked magnitudes;
         these properties fuzz across a wide magnitude range built from
         products of two bounded ints so LargeInt values reach well past
         32 bits without ever overflowing MLton's 32-bit default `int`
         during generation. *)
      val () = section "Properties (sml-check)"

      fun showLI (v : LargeInt.int) = LargeInt.toString v

      (* Non-negative LargeInt magnitudes spread up to ~1e18 (well below
         2^63-1), safe for the unsigned/protobuf varint families. *)
      val genNonNeg : LargeInt.int Check.gen =
        Check.map2 (fn a => fn b => LargeInt.fromInt a * LargeInt.fromInt b)
          (Check.choose (0, 1000000000)) (Check.choose (0, 1000000000))

      (* Signed LargeInt magnitudes, both signs, similarly bounded. *)
      val genSigned : LargeInt.int Check.gen =
        Check.map2 (fn a => fn b => LargeInt.fromInt a * LargeInt.fromInt b)
          (Check.choose (~1000000000, 1000000000)) (Check.choose (~1000000000, 1000000000))

      val () =
        check "prop: encodeUVarint/decodeUVarint round-trips (non-negative)"
          (case Check.quickCheck
                  (Check.forAll genNonNeg showLI
                     (fn v => decodeUVarint (encodeUVarint v)
                                = SOME (v, String.size (encodeUVarint v)))) of
               Check.Passed _ => true
             | Check.Failed _ => false)

      val () =
        check "prop: encodeSVarint/decodeSVarint round-trips (signed, DWARF)"
          (case Check.quickCheck
                  (Check.forAll genSigned showLI
                     (fn v => decodeSVarint (encodeSVarint v)
                                = SOME (v, String.size (encodeSVarint v)))) of
               Check.Passed _ => true
             | Check.Failed _ => false)

      val () =
        check "prop: zigzagEncode/zigzagDecode round-trips (signed)"
          (case Check.quickCheck
                  (Check.forAll genSigned showLI
                     (fn v => zigzagDecode (zigzagEncode v) = v)) of
               Check.Passed _ => true
             | Check.Failed _ => false)

      (* Length-prefixed framing round-trips over random byte strings. *)
      val genByteStr : string Check.gen =
        Check.map (String.implode o List.map Char.chr)
          (Check.resize 300 (Check.listOf (Check.choose (0, 255))))
      fun showByteStr (s : string) = "<" ^ Int.toString (String.size s) ^ " bytes>"

      val () =
        check "prop: encodePrefixed/decodePrefixed round-trips"
          (case Check.quickCheck
                  (Check.forAll genByteStr showByteStr
                     (fn s => decodePrefixed (encodePrefixed s)
                                = SOME (s, String.size (encodePrefixed s)))) of
               Check.Passed _ => true
             | Check.Failed _ => false)

      (* decodeAllU reconstructs an entire packed stream of uvarints. *)
      val genUVarintList : LargeInt.int list Check.gen =
        Check.resize 20 (Check.listOf genNonNeg)

      fun showLIList xs = "[" ^ String.concatWith "," (List.map showLI xs) ^ "]"

      val () =
        check "prop: decodeAllU reconstructs a packed uvarint stream"
          (case Check.quickCheck
                  (Check.forAll genUVarintList showLIList
                     (fn xs =>
                        decodeAllU (String.concat (List.map encodeUVarint xs)) = SOME xs)) of
               Check.Passed _ => true
             | Check.Failed _ => false)
    in
      Harness.run ()
    end

  val run = runAll
end
