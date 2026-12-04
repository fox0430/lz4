## libFuzzer target for the frame decoder. The whole input is a stream of
## frames; it is decoded with a limit, and again with a dictionary, both by
## decompressFrame and by FrameDecoder (which must agree), and its first
## header is read with readFrameInfo (see checkFrameInfo).

import fuzzutil
import lfutil

let dict = block:
  var d = newSeq[byte](1000)
  for i in 0 ..< d.len:
    d[i] = byte((i * 7) and 0xFF)
  d

fuzzTarget:
  template src(): untyped =
    data.toOpenArray(0, int(len) - 1)

  checkFrameDecode(src, 1 shl 22)
  checkStreamMatchesOneShot(src, [1 shl 16], 1 shl 22, dict, useDict = true)
  checkFrameInfo(src)
