## libFuzzer target: the streaming decoders against decompressFrame.
## Byte 0 picks the size of the pieces the input is fed in (1 to 256
## bytes); the rest is a stream of frames. FrameDecoder, fed pieces of
## that size, and decompressStream, reading them from a StringStream, must
## give the verdict, output and error kind of decompressFrame.

import fuzzutil
import lfutil

fuzzTarget:
  if len < 1:
    return 0
  let chunk = 1 + int(data[0])
  template src(): untyped =
    data.toOpenArray(1, int(len) - 1)

  checkStreamMatchesOneShot(src, [chunk, 1, chunk * 3], 1 shl 22)
  checkStreamioMatchesOneShot(src, chunk, 1 shl 22)
