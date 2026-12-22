## Summary

<!-- What does this change do, and why? -->

Closes #

## Checklist

- [ ] No heap allocation, exceptions, locks or dynamic containers in `src/` and `include/`
- [ ] Errors are returned as `Result<T>` or `VoidResult`, every public method is `noexcept`
- [ ] A structure in shared memory has a `static_assert` on its size; a ring buffer moves its head after a fence
- [ ] Access is denied when no policy matches
- [ ] New or changed behaviour has a test that fails without the change, a state machine has a test with injected faults
- [ ] All tests pass with AddressSanitizer and UndefinedBehaviorSanitizer, cppcheck reports no finding
- [ ] `CHANGELOG.md` is updated, and `docs/` if a method, a limit or a reaction changes
- [ ] `NOTICE` and the bill of materials are updated (`python3 tools/generate_sbom.py`)

Please report vulnerabilities in private, see `SECURITY.md`.
