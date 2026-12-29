# Changelog

The versions follow [Semantic Versioning](https://semver.org/).

## [2.2.6] - 2026-12-29

This release replaces all earlier ones.

- Service registry and event dispatch, rate limiting, message authentication through the HSE of the
  NXP S32G, access control, arbitration of the sensor health, and a channel to the Cortex-M7 that is
  protected with E2E Profile 5.
- `SafetyArbitrator` commands the most severe state that the sensor domains or an external monitor
  (`RequestMinimumState()`) require. The emergency stop is latched.
- `DeadSubscriberMonitor` detects a silent subscriber, and `SoaServiceManager::Unsubscribe()` gives
  its place to the next one while events are dispatched.
- 232 tests: the units, the receive path from a SOME/IP frame to the command for the Cortex-M7, and
  the modules on several threads with ThreadSanitizer. MC/DC for 51 of 51 conditions in decisions
  with several conditions, and fuzzing from the sensor-health message to the command.
- Source archive, SPDX bill of materials, results of the tests, SHA-256 checksums, and signed
  attestations of the origin and of the tests.

## Earlier versions

Versions before 2.2.6 are withdrawn and must not be used: some of them contain defects in safety and
security functions.
