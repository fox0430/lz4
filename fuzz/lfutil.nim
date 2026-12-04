## Shared by the libFuzzer targets (lf_*.nim): Nim's initialisation and the
## entry point.
##
## With Nim's goto-based exceptions, an exception (a failed doAssert
## included) that leaves LLVMFuzzerTestOneInput returns to libFuzzer as if
## nothing happened, so the entry point catches everything, prints it and
## aborts.

proc NimMain() {.importc.}
proc c_abort() {.importc: "abort", header: "<stdlib.h>", noreturn.}

proc LLVMFuzzerInitialize(
    argc: ptr cint, argv: ptr ptr cstring
): cint {.exportc, cdecl.} =
  NimMain()

template fuzzTarget*(body: untyped) =
  ## Defines LLVMFuzzerTestOneInput with `body`, which sees the input as
  ## `data` and `len`.
  proc LLVMFuzzerTestOneInput(
      data {.inject.}: ptr UncheckedArray[byte], len {.inject.}: csize_t
  ): cint {.exportc, cdecl.} =
    try:
      body
    except Exception as e:
      # Reporting must not raise past c_abort (stderr may be unwritable).
      try:
        stderr.writeLine "fuzz target failed: ", e.name, ": ", e.msg
        stderr.write e.getStackTrace()
      except Exception:
        discard
      c_abort()
