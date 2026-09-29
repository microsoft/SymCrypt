# Allocation-checking test module

`symcrypttestmodule` shares its checked allocation callbacks with the Windows
test DLL. Allocations have randomized fill and boundary guards, with atomic
total and outstanding counts. Repeated module initialization preserves this
state.

Run it through the existing dynamic-module unit tests:

```sh
python3 scripts/test.py bin dynamic:bin/module/libsymcrypttestmodule.so noperftests
```

On macOS, use `libsymcrypttestmodule.dylib`. In Linux test packages the module
is in `test/`, alongside `symcryptunittest`.

The unit-test executable destroys its implementation objects, releases its
performance caches, and calls the module's explicit teardown function before
unloading it. Teardown releases the module's cached curves, prints the
outstanding checked allocation count, and fatals if the count is nonzero. The
POSIX module destructor invokes the same once-guarded teardown as a fallback.
Cached-curve allocations remain counted until freed. All callers and threads
must finish using the module before unload; reloading it within the same test
process is not supported by the symbol lookup cache.

This is a test-only module linked to the static SymCrypt implementation, not
the production FIPS module. Production dynamic-module tests remain separate;
their startup self-tests and integrity checks are unchanged.

Like the other shared modules, this target is not built in `Sanitize`
configurations. The existing statically linked sanitizer tests remain enabled.
