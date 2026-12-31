<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# open-uicc documentation

A portable, dependency-free C implementation of a SIM/UICC/USIM.

## Which page

| You are | Read |
|---|---|
| Consuming the library as-is, on a unix or embedded host | [integration.md](integration.md) — API and buffer contracts, CMake, the port surface, storage backends, provisioning |
| Settings of the card: profile files byte by byte, ATR, constants, build options, port hooks, production checklist | [configuration.md](configuration.md) |
| Changing the library | [architecture.md](architecture.md) — code map, state model, storage encoding, testing |
| Testing a card (this library or a physical card in a PC/SC reader) | [card-tests.md](card-tests.md) |
| COMP128-2 and COMP128-3 described for implementers (not implemented) | [comp128-2-3.md](comp128-2-3.md) |
| Planning work: the next steps, their size and their specifications | [roadmap.md](roadmap.md) |
| Making a card: blank COS and personalization script | [../profile/README.md](../profile/README.md) |

## Sources of truth

| Topic | Where |
|---|---|
| Public API | [`include/open-uicc/softsim/softsim.h`](../include/open-uicc/softsim/softsim.h) — eight functions; [`applet.h`](../include/open-uicc/softsim/applet.h) — optional card applications |
| Build options | root [`CMakeLists.txt`](../CMakeLists.txt), echoed by [`config.h`](../include/open-uicc/softsim/config.h) |
| Feature boundaries, spec deviations, demo setup | [README](../README.md) |

## Conventions

Spec claims carry their clause ("TS 102 221 §11.1.1"). "Unix host" means the default
POSIX build; "embedded host" means a flash-backed target supplying the port layer.
Paths are repository-relative.
