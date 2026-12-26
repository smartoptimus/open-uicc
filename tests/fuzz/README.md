<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Fuzz targets

libFuzzer targets for the input that comes from outside the card: commands
from the terminal and the personalization string. They are built with
`-DCONFIG_BUILD_FUZZERS=y` and clang only; the whole tree is then built with
the address and undefined behaviour sanitizers.

| Target | Input | What it reaches |
|---|---|---|
| `fuzz_apdu_t0` | a session for `ss_transact()` | the T=0 path, as from a reader or vpcd |
| `fuzz_apdu_app` | a session for `ss_application_apdu_transact()` | whole APDUs, short and extended, as from a modem |
| `fuzz_apdu_parse` | one request for `ss_apdu_parse_exhaustive()` | the parser with requests up to 600 bytes; it checks that Lc fits `apdu->cmd`, the bytes taken are inside the request and the data is where the request has it, an extended Lc above 256 with its data in `apdu->ext_cmd` |
| `fuzz_profile` | a personalization string | `ss_profile_from_string()` (needs `-DCONFIG_USE_UTILS=y`) |

A **session** is a sequence of commands, each as a length byte and that many
bytes (at most 24 commands). It lets the fuzzer reach states that take several
commands: a selection, a verified PIN, data waiting for GET RESPONSE, a
proactive command, an OTA message in parts. An input that is not a session is
one command. Each session runs in a new context; the host's `ss_poll()` comes
after each command.

## Corpus

`gen_corpus.py` makes the seeds at build time from the APDU scripts in
[`tests/scripts`](../scripts): every command alone and every script as one
session, plus the length edges of the parser (short Lc that claims more than
there is, extended Lc of 255, 256 and 257). New scripts become seeds by
themselves. Lines that use values of the card description (`$adm`) are left
out.

## Running

```sh
CC=clang cmake -S . -B build-fuzz -DBUILD_TESTING=y -DCONFIG_BUILD_FUZZERS=y \
      -DCONFIG_USE_UTILS=y -DCONFIG_USE_SYSTEM_HEAP=y
cmake --build build-fuzz
# replay the seeds (also done by ctest as *_corpus)
(cd build-fuzz && ctest -R '_corpus$')
# search; new inputs go into the first directory, findings to crashes/
mkdir -p crashes work && cp build-fuzz/tests/fuzz/corpus/apdu/* work/
build-fuzz/tests/fuzz/fuzz_apdu_app work -max_total_time=600 -max_len=4096 -artifact_prefix=crashes/
```

On Debian and Ubuntu, clang needs `libclang-rt-dev` for the sanitizer and
fuzzer runtimes, and `llvm` for `llvm-symbolizer` (source lines in the ASan
reports).

The profile is copied into a temporary directory and copied again every 64
inputs. A finding that depends on what an earlier input wrote can therefore
need the inputs before it; running the reproducer alone starts with a fresh
copy.

A reproducer of a fixed finding belongs into the corpus, so that the replay
keeps it fixed: as an APDU script line in `tests/scripts`, or added in
`gen_corpus.py`.
