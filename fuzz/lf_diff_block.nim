## libFuzzer target: differential test of the block decoder against
## liblz4's LZ4_decompress_safe, without and with a dictionary. Both must
## accept the same blocks with the same output, apart from the known
## differences (see tests/libdiff.nim).
##
## The first two input bytes choose the output capacity; the rest is the
## block.

import libdiff
import lfutil

let dict = block:
  var d = newSeq[byte](1000)
  for i in 0 ..< d.len:
    d[i] = byte((i * 7) and 0xFF)
  d

fuzzTarget:
  if len < 2:
    return 0
  let cap = int(data[0]) or (int(data[1]) shl 8)
  template src(): untyped =
    data.toOpenArray(2, int(len) - 1)

  discard checkBlockAgainstLib(src, cap)
  discard checkBlockAgainstLib(src, cap, dict, useDict = true)
