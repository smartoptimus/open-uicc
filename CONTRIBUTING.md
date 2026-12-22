<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Contributing

- Code is written here from the specifications (ETSI, 3GPP, GlobalPlatform, ISO/IEC);
  code from other projects is not taken over. Name the clause behind a rule in the
  comment next to it.
- Every source file starts with `SPDX-License-Identifier: CC-BY-SA-4.0`; there is no
  copyright line. A contribution is made under that license.
- Commits: Conventional Commits subjects (`fix(ota): ...`), signed off
  (`git commit -s`).
- Format with `clang-format` (`.clang-format`); CI checks it.
- A change in behaviour comes with a test: an APDU script in `tests/scripts` when the
  card can be driven to it with commands, a unit test otherwise
  ([docs/architecture.md](docs/architecture.md), "Testing").
- The test profile is changed in `profile/perso.apdu` (`profile/lock.apdu` ends it); `files/` and the ROM arrays are
  made from it ([profile/README.md](profile/README.md)).
