## libFuzzer target: differential test of the frame decoder against
## LZ4F_decompress, on the first frame of the input. Both must accept the
## same frames with the same output, apart from the known differences (see
## tests/libdiff.nim).

import libdiff
import lfutil

fuzzTarget:
  discard checkFrameAgainstLib(data.toOpenArray(0, int(len) - 1))
