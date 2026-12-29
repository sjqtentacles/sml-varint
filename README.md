# sml-varint

[![CI](https://github.com/sjqtentacles/sml-varint/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-varint/actions/workflows/ci.yml)

Variable-length integer codecs in pure Standard ML — **LEB128** (unsigned and
signed), **zigzag**, and **Protocol Buffers** varints, plus length-delimited
framing and incremental stream decoding.

A varint stores an integer in one or more bytes, using fewer bytes for small
magnitudes — the workhorse encoding behind Protocol Buffers, DWARF, WebAssembly,
SQLite, and many wire formats. This library is a single, self-contained
`Varint` structure over the Basis library, with no dependencies, no FFI, no
threads, and no clock — same bytes in, same bytes out, every time. All values
are `LargeInt.int` (arbitrary precision under both compilers), so 64-bit
quantities never overflow MLton's 32-bit default `int`; raw bytes are an opaque
`string` of 8-bit `char`s (the sjqtentacles byte convention). Decoders return
`NONE` on truncated input rather than raising.

The unsigned/zigzag/protobuf byte forms are **byte-identical to
[`sml-protobuf`](https://github.com/sjqtentacles/sml-protobuf)**'s inlined
`Protobuf.encodeVarint`/`decodeVarint`/`zigzagEncode`/`zigzagDecode` — this
library extracts and generalizes that logic, so `sml-protobuf` could later be
refactored to depend on `sml-varint` as a drop-in (a future follow-up, not part
of this release).

Verified against the **Protocol Buffers encoding-guide vectors** and the
**DWARF signed-LEB128** examples on both **MLton** and **Poly/ML**.

## API

```sml
structure Varint : sig
  exception Varint of string

  (* LEB128, unsigned (base-128). encodeUVarint raises on a negative argument. *)
  val encodeUVarint : LargeInt.int -> string
  val decodeUVarint : string -> (LargeInt.int * int) option   (* value, bytes consumed *)

  (* LEB128, signed (DWARF-style sign extension). *)
  val encodeSVarint : LargeInt.int -> string
  val decodeSVarint : string -> (LargeInt.int * int) option

  (* zigzag mapping (protobuf sint), consistent with sml-protobuf. *)
  val zigzagEncode  : LargeInt.int -> LargeInt.int
  val zigzagDecode  : LargeInt.int -> LargeInt.int

  (* Protocol Buffers varint (two's-complement negatives, n + 2^64).
     encodeVarint raises unless ~2^63 <= n < 2^64; decodeVarint, decodeZigzag
     and decodePrefixed return NONE past 10 bytes or 64 bits. *)
  val encodeVarint  : LargeInt.int -> string
  val decodeVarint  : string -> (LargeInt.int * int) option

  (* protobuf sint32/sint64: zigzag then LEB128. encodeZigzag raises unless
     ~2^63 <= n < 2^63. *)
  val encodeZigzag  : LargeInt.int -> string
  val decodeZigzag  : string -> (LargeInt.int * int) option

  (* length-delimited framing: a uvarint byte-length prefix then that many bytes. *)
  val encodePrefixed : string -> string
  val decodePrefixed : string -> (string * int) option        (* payload, total consumed *)

  (* incremental / stream decode. *)
  val decodeUVarintAt : string * int -> (LargeInt.int * int) option   (* value, consumed from offset *)
  val decodeAllU      : string -> LargeInt.int list option            (* NONE iff trailing varint truncated *)
end
```

Three encodings of negative numbers, for clarity:

| number | `encodeUVarint` | `encodeSVarint` (signed LEB128) | `encodeZigzag` (protobuf sint) | `encodeVarint` (protobuf int) |
|-------:|:----------------|:--------------------------------|:-------------------------------|:------------------------------|
| `~1`   | *raises*        | `7f`                            | `01`                           | `ff ff ff ff ff ff ff ff ff 01` |
| `~2`   | *raises*        | `7e`                            | `03`                           | `fe ff ff ff ff ff ff ff ff 01` |

Use signed LEB128 when you control both ends and want compact small negatives;
use zigzag (`encodeZigzag`) for protobuf `sint32`/`sint64` interop; use
`encodeVarint` for protobuf `int32`/`int64` (which spends 10 bytes on any
negative).

### Example

```sml
val frame = Varint.encodeUVarint 300                (* bytes: ac 02 *)

(* decode reports how many bytes it consumed, so you can walk a stream *)
val SOME (v, n) = Varint.decodeUVarint "\172\002"   (* (300, 2) *)

(* a packed stream of uvarints, decoded in one shot *)
val packed = String.concat (List.map Varint.encodeUVarint [1, 300, 128, 16384])
val SOME [1, 300, 128, 16384] = Varint.decodeAllU packed

(* truncated input is graceful, never raises *)
val NONE = Varint.decodeUVarint "\128"              (* lone continuation byte *)
```

Running [`examples/demo.sml`](examples/demo.sml) with `make example` prints:

```
unsigned LEB128 (encodeUVarint):
  0           = 00
  1           = 01
  127         = 7F
  128         = 80 01
  300         = AC 02
  16384       = 80 80 01
  4294967296  = 80 80 80 80 10
signed LEB128 (encodeSVarint):
  0           = 00
  ~1          = 7F
  63          = 3F
  64          = C0 00
  ~64         = 40
  ~128        = 80 7F
zigzag + LEB128 (encodeZigzag, protobuf sint):
  0           = 00
  ~1          = 01
  1           = 02
  ~2          = 03
  2147483647  = FE FF FF FF 0F
  ~2147483648 = FF FF FF FF 0F
protobuf varint, two's-complement (encodeVarint ~1):
  ~1          = FF FF FF FF FF FF FF FF FF 01
stream decode (decodeAllU of a packed stream):
  bytes  = 01 AC 02 80 01 80 80 01
  values = [1, 300, 128, 16384]
```

## Build & test

Requires [MLton](http://mlton.org/) and/or [Poly/ML](https://polyml.org/).

```sh
make test        # build + run the suite under MLton
make test-poly   # run the suite under Poly/ML
make all-tests   # both
make example     # build + run the demo
make clean
```

## Installing with smlpkg

```sh
smlpkg add github.com/sjqtentacles/sml-varint
smlpkg sync
```

Reference `lib/github.com/sjqtentacles/sml-varint/varint.mlb` from your own
`.mlb` (MLton / MLKit), or feed `sources.mlb` to `tools/polybuild` (Poly/ML).

## Layout

```
sml.pkg                                       smlpkg manifest
Makefile                                      MLton + Poly/ML targets
.github/workflows/ci.yml                      CI: MLton + Poly/ML
lib/github.com/sjqtentacles/sml-varint/
  varint.sig     VARINT signature
  varint.sml     codec implementation (shared base-128 core)
  sources.mlb    ordered source list
  varint.mlb     public basis
examples/
  demo.sml       encodes integers in every codec + decodes a stream
test/
  harness.sml    shared assertion harness
  test.sml       LEB128 / zigzag / protobuf / framing / stream vectors (108 checks)
  entry.sml / main.sml
tools/polybuild  Poly/ML build wrapper
```

## Tests

108 deterministic checks: byte-exact **unsigned LEB128** at the `0`/`1`/`127`/
`128`/`16383`/`16384`/`2^32` boundaries (`300` → `ac 02`, `624485` →
`e5 8e 26`); byte-exact **signed LEB128** (DWARF sign-extension: `~1` → `7f`,
`64` → `c0 00`, `~128` → `80 7f`); **zigzag** golden pairs (`~1`→`1`, `1`→`2`,
`~2`→`3`, `2147483647`→`4294967294`, `~2147483648`→`4294967295`); **protobuf**
two's-complement parity (`encodeVarint ~1` → ten bytes `ff…01`, decoding back to
`2^64-1`); length-prefixed framing; multi-value **stream decode** and
**truncated-input** behavior (always `NONE`, never an exception); and
deterministic round-trip fuzzing across all codecs including 64-bit magnitudes.
Run `make all-tests` to verify identical output under both compilers.

## License

MIT. See [LICENSE](LICENSE).
