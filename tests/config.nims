switch("path", "$projectDir/../src")
# Optimise the tests but keep every runtime check (bounds, ranges, overflow):
# an IndexDefect or RangeDefect in the library is a bug the tests must catch.
switch("opt", "speed")

# The link flags of tests/clz4.nim (default -llz4). CI points this at a
# static liblz4.a so that the system liblz4.so is not picked up instead.
if existsEnv("CLZ4_LINK"):
  switch("define", "clz4Link=" & getEnv("CLZ4_LINK"))

# tests/tlimits.nim: the limit of one buffer lowered to 32 MiB, so that its
# paths run with 64-bit ints and buffers of a few MiB.
if projectName() == "tlimits":
  switch("define", "lz4MaxOneBuffer=33554432")
