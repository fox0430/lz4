## libFuzzer target: readFrameInfo against LZ4F_getFrameInfo on the
## prefixes of the input (see checkFrameInfoAgainstLib in tests/libdiff.nim).

import libdiff
import lfutil

fuzzTarget:
  checkFrameInfoAgainstLib(data.toOpenArray(0, int(len) - 1))
