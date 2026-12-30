(* varint.sig

   Variable-length integer codecs in pure Standard ML.

   A "varint" stores an integer in one or more bytes, using fewer bytes for
   small magnitudes. Every codec here treats raw bytes as a `string` of 8-bit
   `char`s (the sjqtentacles byte convention) and uses `LargeInt.int` for
   values so that 64-bit quantities never overflow MLton's 32-bit default
   `int`. Decoders return `NONE` on truncated/empty input rather than raising.

   Three families are provided:

     - LEB128, unsigned  (`encodeUVarint` / `decodeUVarint`): base-128, least-
       significant 7-bit group first, with the high bit of each byte set on
       all but the final byte (the "continuation" bit). This is also the
       Protocol Buffers `varint` wire form for non-negative values.

     - LEB128, signed   (`encodeSVarint` / `decodeSVarint`): the DWARF-style
       signed LEB128 that sign-extends from bit 6 of the final byte. Distinct
       from zigzag: small negative numbers stay compact via sign extension.

     - Protocol Buffers varint + zigzag (`encodeVarint` / `decodeVarint`,
       `zigzagEncode` / `zigzagDecode`, `encodeZigzag` / `decodeZigzag`):
       byte-compatible with `sml-protobuf`'s `Protobuf.encodeVarint` /
       `decodeVarint`. `encodeVarint` maps negative inputs through their
       unsigned two's-complement (n + 2^64) exactly as protoc does for
       int32/int64; `zigzag` is the mapping used by protobuf's sint32/sint64.

   Framing/streaming helpers:

     - `encodePrefixed` / `decodePrefixed`: a uvarint byte-length prefix
       followed by that many raw bytes (length-delimited framing).
     - `decodeUVarintAt`: decode one uvarint starting at a byte offset,
       returning (value, bytesConsumed-from-offset) — the primitive for
       walking a packed stream.
     - `decodeAllU`: decode an entire packed stream of uvarints to a list,
       returning `NONE` if the final varint is truncated.

   Every decoder reports the number of bytes consumed so callers can advance
   through a byte stream incrementally. *)

signature VARINT =
sig
  exception Varint of string

  (* ---- LEB128, unsigned (base-128) ---- *)
  (* `encodeUVarint` raises `Varint` on a negative argument. The LEB128
     decoders accept any length (arbitrary precision), at a cost quadratic in
     the number of continuation bytes; the 64-bit decoders below do not. *)
  val encodeUVarint : LargeInt.int -> string
  val decodeUVarint : string -> (LargeInt.int * int) option   (* value, bytes consumed *)

  (* ---- LEB128, signed (DWARF-style sign extension) ---- *)
  val encodeSVarint : LargeInt.int -> string
  val decodeSVarint : string -> (LargeInt.int * int) option

  (* ---- zigzag mapping (protobuf sint), consistent with sml-protobuf ---- *)
  val zigzagEncode : LargeInt.int -> LargeInt.int
  val zigzagDecode : LargeInt.int -> LargeInt.int

  (* ---- Protocol Buffers varint (two's-complement negatives) ---- *)
  (* Byte-identical to sml-protobuf's Protobuf.encodeVarint/decodeVarint for
     64-bit values. `encodeVarint` raises `Varint` unless ~2^63 <= n < 2^64;
     `decodeVarint` returns NONE after 10 bytes or for a value of 2^64 or more. *)
  val encodeVarint : LargeInt.int -> string
  val decodeVarint : string -> (LargeInt.int * int) option

  (* ---- protobuf sint32/sint64: zigzag then LEB128 ---- *)
  (* `encodeZigzag` raises `Varint` unless ~2^63 <= n < 2^63; `decodeZigzag`
     has the limits of `decodeVarint`. *)
  val encodeZigzag : LargeInt.int -> string
  val decodeZigzag : string -> (LargeInt.int * int) option

  (* ---- length-delimited framing ---- *)
  (* The length has the limits of `decodeVarint`. *)
  val encodePrefixed : string -> string
  val decodePrefixed : string -> (string * int) option        (* payload, total bytes consumed *)

  (* ---- incremental / stream decode ---- *)
  val decodeUVarintAt : string * int -> (LargeInt.int * int) option   (* value, bytes consumed from offset *)
  val decodeAllU      : string -> LargeInt.int list option            (* NONE iff a trailing varint is truncated *)
end
