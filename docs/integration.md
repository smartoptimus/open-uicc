# Integration

Consuming this library as a black box — nothing on this page requires editing library
sources.

## The API

[`include/open-uicc/softsim/softsim.h`](../include/open-uicc/softsim/softsim.h) is the
whole call surface — eight functions. Headers under `src/` are internal.

| Function | Contract |
|---|---|
| `ss_new_ctx()` | Allocate one card context. One context = one card. |
| `ss_free_ctx(ctx)` | Teardown. May write the location files like `ss_reset()`, so tear storage down after it. |
| `ss_reset(ctx)` | Card reset: clears the logical channel, SMS and proactive state. Call on card power-on/off/reset. May write the location files after a remote EF.IMSI change. |
| `ss_atr(ctx, buf, len)` | Writes the ATR, returns its length. Size the buffer for the ISO/IEC 7816-3 §8.1 maximum (TS + 32 = 33 bytes). The ATR declares *no extended Lc/Le* (card-capabilities byte 3, b7=0), matching the fixed 256-byte APDU buffers. The interface bytes come from EF `a016` of the profile if it has valid ones ([configuration.md](configuration.md)). |
| `ss_pps(ctx, req, req_len, rsp, rsp_max, &fidi)` | PPS exchange after the ATR (ISO/IEC 7816-3 §9), for an integrator who drives the I/O line: returns the response length or 0 (no answer: the terminal resets the card); `fidi` gets the Fi/Di to use. PC/SC readers do the PPS themselves. |
| `ss_transact(ctx, rsp, rsp_len, req, &req_len)` | T=0 TPDU exchange. `req_len` is in/out: pass what you have (a concatenated stream is legal — input is truncated at 261 = 5-byte header + 256 body), it returns the bytes actually consumed. Requests shorter than the 5-byte header are answered `6700`. |
| `ss_application_apdu_transact(...)` | Same signature, application level: accepts 4-byte case-1 APDUs, auto-issues GET RESPONSE on `61xx` and retries with the corrected length on `6Cxx`. The right entry point for a modem host. |
| `ss_poll(ctx)` | Advances the proactive tasks (SMS-TX, REFRESH). A REFRESH after remote file management goes out with the RFM exchange itself; `ss_poll()` drives its retries and the TERMINAL RESPONSE timeout. Call periodically — the demo host uses 5 s ([`main.c`](../src/softsim/main.c)). |
| `ss_is_suspended(ctx)` | Unless `CONFIG_DISABLE_SUSPEND`: whether the terminal suspended the card. The stored state survives `ss_reset()`; if the profile has EF A009 it also survives a new context (after a power loss), and is then found on the first command. The suspension ends with RESUME, whatever its result, or with any command other than SELECT (P1 not `04`), READ BINARY, READ RECORD, TERMINAL CAPABILITY and GET RESPONSE (TS 102 221 11.1.22). |

## Card applications (optional)

[`include/open-uicc/softsim/applet.h`](../include/open-uicc/softsim/applet.h) adds card
applications next to the file system. Without a call to it, the card has only the
GlobalPlatform Issuer Security Domain (AID `A000000151000000`).

| Function | Contract |
|---|---|
| `ss_applet_register_module(module)` | Registers a native executable module (callbacks in `struct ss_applet_ops`); `module` must stay valid. Process-wide, shared by all contexts; at most 8. The ISD installs instances of it with INSTALL over SCP03, the registry of instances lives in EF `a007` of each profile. |
| `ss_applet_unregister_module(module)` | Not while an instance is selected on a channel. Its instances stay installed and become selectable again when it is registered again. |
| `ss_applet_register_loader(loader)` | Handler of INSTALL [for load], LOAD and DELETE of loaded load files, for a virtual machine. It registers a module for each executable module it links. Without it these commands answer `6A81`. The Java Card virtual machine of this repository is one (below). |

**Java Card applets** ([`jcvm.h`](../include/open-uicc/softsim/jcvm.h), the library
`jcvm` in [`src/softsim/jcvm`](../src/softsim/jcvm)). `ss_jcvm_init()` starts the Java
Card virtual machine and runtime environment (Java Card 3.2 Classic): it reads the
loaded CAP files and the heap from storage, registers the load file handler and one
module per applet class. The ISD then loads CAP files (INSTALL [for load] and LOAD of
the load file data block, `C4` after optional `E2` DAP blocks), installs their applets
(INSTALL [for install], the instance AID, privileges and application data passed to
`install(byte[], short, byte)` as Runtime Environment Specification 11.2.1 has it),
selects them (`select()`, then `process()` with the SELECT command) and deletes them
(DELETE, `6985` while objects of the instance are referenced from other contexts or
static fields, or a load file that another one imports). Call it once after the
storage path is set and before the first command, `ss_jcvm_exit()` when done; the
program [`main.c`](../src/softsim/main.c) does. The loaded CAP files and the heap are
blobs of the storage (`ss_storage_blob_*()` in [`storage.h`](../include/open-uicc/softsim/storage.h),
`3f00/ca0001xx` and `3f00/ca000001`/`ca000002`), not files of the card. The limits are
compile-time constants of [`jcvm_i.h`](../src/softsim/jcvm/jcvm_i.h):

| Constant | Default | Meaning |
|---|---|---|
| `JC_MAX_LOADED` | 32 | Loaded CAP files (packages) |
| `JC_MAX_OBJECTS` | 4096 | Objects of the heap |
| `JC_HEAP_SIZE` | 128 KiB | Persistent objects (contents and 16 bytes each) |
| `JC_TRANSIENT_SIZE` | 4 KiB | Contents of transient arrays |
| `JC_COMMIT_CAPACITY` | 4096 | Bytes a transaction can change (with 6 bytes per write) |
| `JC_STACK_WORDS`, `JC_MAX_FRAMES` | 1024, 64 | Interpreter stack |
| `JC_MAX_APPLETS` | 32 | Applet instances |
| `JC_LOAD_MAX` | 256 KiB | A load file in LOAD |

A selected application gets every command of its logical channel except SELECT,
MANAGE CHANNEL, GET RESPONSE and the card-wide commands with CLA `80` (TERMINAL
PROFILE, FETCH, TERMINAL RESPONSE, ENVELOPE, SUSPEND UICC, TERMINAL CAPABILITY);
its `select()` answer is the response to SELECT.
Commands with secure messaging reach only modules with `secure_messaging` set.
After INSTALL [for personalization] the ISD passes the STORE DATA commands of its
secure channel session (or of remote application management) to the module's
`process_data(aid, aid_len, cmd)`, without the secure messaging, until the last block;
a module without that callback refuses INSTALL [for personalization] (`6985`).
The library has one module of its own besides the registered ones: the Access Rule
Application of GlobalPlatform Secure Element Access Control (ARA-M and ARA-Cs,
[`ara.c`](../src/softsim/uicc/ara.c), see [configuration.md](configuration.md)
`a015`); it needs no registration and counts apart from the 8.

**File access of applications** ([`fileview.h`](../include/open-uicc/softsim/fileview.h),
TS 102 241 §7). `ss_fv_open(app_aid, fs_aid, admin)` gives an application a view of the
UICC file system (no `fs_aid`) or of an ADF when its INSTALL gave it an access domain
for it; NULL otherwise or for "no access". A view has its own current file, starts at
the MF or the ADF and cannot select files outside them (`6A82`). The access rules of
the files apply with the key references of the access domain (and ALWAYS only with its
ALWAYS bit), not with the PINs verified at the terminal; full access passes everything
but NEVER. The functions return the status word of the command, also for RETRIEVE
DATA and SET DATA of BER-TLV EFs; access rules referenced by SE ID follow the security
environment of the view's channel.

**Toolkit applications** ([`toolkit.h`](../include/open-uicc/softsim/toolkit.h), the
CAT Runtime Environment of TS 102 241 §6 in
[`cat_re.c`](../src/softsim/uicc/cat_re.c)). An instance installed with toolkit
parameters gets `process_toolkit(aid, aid_len, tk)` calls: once with event 0 right
after INSTALL to register (menu entries, events, timers, poll interval, file events),
then on each event it is registered to, in the order of priority and installation.
The handle gives the EnvelopeHandler (`ss_tk_envelope()`), the EnvelopeResponseHandler
(`ss_tk_post()`) and the ProactiveHandler (`ss_tk_send()`) as table 2 of TS 102 241
allows. `ss_tk_send()` queues the command; the TERMINAL RESPONSE comes to the callback
given with it, with the ProactiveHandler available again. An application that finds
the handler busy registers to `SS_TK_EVENT_PROACTIVE_HANDLER_AVAILABLE`. The card
refuses the system proactive commands, TIMER MANAGEMENT of another application's timer,
channel commands for another application's channel, OPEN CHANNEL beyond the
application's channels and DECLARE SERVICE for a service identifier the application
did not get from `ss_tk_allocate_service_identifier()` (`-EPERM`). An application gets
the formatted (U)SAT events of TS 31.130 for its TARs with the application data from
`ss_tk_secured_data()`. It sends SET UP MENU, SET UP
EVENT LIST and POLL INTERVAL/POLLING OFF itself at the start of a CAT session and when
the registrations change.

**Buffer contracts** ([`softsim.c`](../src/softsim/uicc/softsim.c),
[`apdu.h`](../src/softsim/uicc/apdu.h)):

- Response buffer ≥ **258** bytes (256-byte body + status word) — both transact
  functions return 0 *without processing* on anything smaller.
- `Le = 0` encodes **256**: full-size response bodies are legal and occur in practice.
  Never clamp Le below 256.
- Misuse guards are `assert()`. `-DNDEBUG` turns them into
  silent corruption — don't ship it unaudited.

**No TX callback.** The card is strictly request/response: pending proactive data
rewrites a successful SW to `91xx` and the terminal FETCHes it as a normal APDU.

**Threading.** No locking anywhere. Serialize every call on a context — including
`ss_poll()` — on one thread or under one lock.

Lifecycle: `ss_new_ctx → ss_atr → { ss_*transact | ss_poll }* → ss_reset (on card
reset) → ss_free_ctx`. Minimal end-to-end example:
[`tests/init/init_test.c`](../tests/init/init_test.c).

## Integration topologies

The API is identical everywhere — what differs is which processor calls it and what
carries reset/APDU to it.

**Radio module** (SiP/SoC with an internal modem plus an application core). The
library runs on the application core; the modem side exposes a software-SIM hook and
forwards reset/APDU over the module-internal IPC. The IPC handler is the
serialization point (the [threading rule](#the-api) applies); storage is the
application core's flash. The same shape works one level down — baseband firmware
calling the API directly in place of its ISO 7816 driver, with storage in modem NVM.

```
┌─ radio module (SiP/SoC) ───────────────────────────────────────────────┐
│  ┌─ modem core ──────┐                    ┌─ application core ──────┐  │
│  │                   │                    │                         │  │
│  │ SIM driver        │    reset / APDU    │ IPC glue                │  │
│  │ (software-SIM     │  ◄──────────────►  │  └─► softsim            │  │
│  │  hook)            │    (module IPC)    │       └─► ss_f* port    │  │
│  │                   │                    │                         │  │
│  └───────────────────┘                    └─────────────────────────┘  │
│                                                        ▼               │
│                                                  module flash          │
└────────────────────────────────────────────────────────────────────────┘
```

**External MCU/MPU** beside an off-the-shelf modem. Two transports:

- The physical SIM pins: the MCU implements the ISO 7816-3 electrical and T=0
  character layer and hands complete TPDUs to `ss_transact` — the library is
  TPDU-level, not PHY. The modem drives the lines at class B/C levels (3 V / 1.8 V,
  modem-powered VCC), which rarely match the MCU's I/O bank: level shifting /
  current-voltage adjustment between modem and MCU is normally required.
- A modem-vendor remote-SIM message protocol (UART/USB): APDUs arrive as messages
  and `ss_application_apdu_transact` fits directly.

This is the only topology where reset is signalled electrically (RST pin or protocol
event → `ss_reset`); storage and keys live entirely on the MCU.

```
┌─ modem ──────────────┐                         ┌─ MCU / MPU ─────────────┐
│                      │                         │                         │
│ SIM driver + PHY     │      7816 pins, T=0     │ 7816 UART glue          │
│ (class B/C levels)   │  ◄───────────────────►  │  └─► ss_transact()      │
│                      │     (level shifting)    │                         │
│                      │                         │ message glue            │
│                      │   remote-SIM messages   │  └─► ss_application_    │
│                      │  ◄───────────────────►  │       apdu_transact()   │
└──────────────────────┘       (UART / USB)      └─────────────────────────┘
                                                              ▼
                                                          MCU flash
```

Both topologies provide [the port surface](#the-port-surface); the external-MCU
topology additionally owns the 7816/transport layer, which is out of scope for this
library.

## Building with CMake

Consume with `add_subdirectory`: tests are auto-disabled for embedded projects
(project-name gate in the root [`CMakeLists.txt`](../CMakeLists.txt)). `install()` is
not usable as shipped — `TARGET_CPU` is never set and no target sets `PUBLIC_HEADER`,
so headers are never installed; link the static archives from the build tree instead.
**Link order matters**: `[jcvm] uicc milenage crypto storage [utils]`.

Options (root `CMakeLists.txt`; echoed at compile time by
[`config.h`](../include/open-uicc/softsim/config.h)):

| Option | Effect |
|---|---|
| `CONFIG_USE_SYSTEM_HEAP` | `malloc`/`free` instead of `port_malloc`/`port_free` |
| `CONFIG_USE_LOGS` | `SS_LOGP` is live and links against `ss_logp` — which **you** must provide (see [Logging](#logging)) |
| `CONFIG_COMPACT_STORAGE` | `storage.c` stores raw bytes instead of hex text (see [Storage](#storage-backends)) |
| `CONFIG_NO_DEFAULT_IMPL` | Drops the default POSIX `fs.c` (and the utils key-load default) |
| `CONFIG_ALT_FILE_SEPARATOR` | `_` instead of `/` in storage paths — flat, directory-less stores |
| `CONFIG_EXTERNAL_CRYPTO_IMPL` | You provide the five functions of [`crypto.h`](../include/open-uicc/softsim/crypto.h) |
| `CONFIG_EXTERNAL_KEY_LOAD` | Keys resolved via weak `ss_load_key_external()` at use. Mutually exclusive with the above (`#error`-enforced) |
| `CONFIG_USE_UTILS` | Adds the `utils` lib: profile decode + provisioning |
| `CONFIG_DISABLE_SUSPEND` | Drops SUSPEND UICC (built by default; `CONFIG_USE_EXPERIMENTAL_SUSPEND_COMMAND` is accepted and ignored). With it, clear bit 2 of the additional information in EF.UMPC (`2f08`), which tells the terminal that the card can be suspended. The resume token comes from `ss_utils_random()` (`crypto.h`): host builds have a default (`getrandom()`); with `CONFIG_NO_DEFAULT_IMPL` provide it from the platform's RNG, otherwise SUSPEND is refused with `6985`. The stored state goes to EF A009 if the profile has it (one write per SUSPEND and one per RESUME), otherwise it is kept in RAM only |
| `CONFIG_BUILD_LIB_ONLY` | Skips the unix `softsim` demo executable |
| `CONFIG_DISABLE_SMS` | Drops the SMS codec and rx/tx and, with them, RFM/OTA remote commands, the card's BIP channel with CAT_TP (`bip.c`, `cattp.c`), AES decrypt, AES-CMAC and the REFRESH they drive (incl. both changed-file lists). CAT stays: TERMINAL PROFILE answers `9000`; an SMS-PP DOWNLOAD envelope answers `6F00`, which TS 31.111 clause 7.1.1.1 maps to an RP-ACK, and logs an error. Leave EF.UST service n°28 set: clearing it makes the terminal store class-2 messages in EF.SMS, which the shipped `files/` tree does not have |
| `CONFIG_DISABLE_GP` | Drops card applications, the GlobalPlatform ISD and SCP03 (`applet.c`, `gp_isd.c`, `scp03.c`): SELECT by DF name finds ADFs only, secure messaging is answered `6882` as before, and the functions of `applet.h` are not built. Together with `CONFIG_DISABLE_SMS` it also takes AES decryption out of the link. The EFs `a006`–`a008`, `a020`–`a022` of the profile are then unused; SCP81 (`scp81.c`, `tls.c`) goes too |
| `CONFIG_DISABLE_JCVM` | Drops the Java Card virtual machine (the library `jcvm`; implied by `CONFIG_DISABLE_GP`). The program `softsim` then has no load file handler: INSTALL [for load] answers `6A81` |
| `CONFIG_ENABLE_SANITIZE` / `CONFIG_BUILD_FUZZERS` | Development builds only |
| `CONFIG_SS_STORAGE_PATH_DEFAULT` (`"./files"`), `CONFIG_SS_STORAGE_PATH_MAX` (`100`) | Storage root and path-length cap |

## The port surface

### File I/O

Eleven weak symbols in [`fs.h`](../include/open-uicc/softsim/fs.h) — `ss_fopen`,
`ss_fclose`, `ss_fread`, `ss_fwrite`, `ss_file_size`, `ss_delete_file`,
`ss_delete_dir`, `ss_fseek`, `ss_access`, `ss_create_dir` and the optional
`ss_truncate` — with stdio/POSIX semantics. Default POSIX implementation:
[`src/softsim/fs.c`](../src/softsim/fs.c), built unless `CONFIG_NO_DEFAULT_IMPL`.

- `storage_path`, `ss_storage_set_path()` and `ss_storage_get_path()` are weak
  definitions in `storage.c`; a port may define its own.
- `ss_truncate()` lets RESIZE FILE shrink a file in place. Without it, a shrink
  rewrites the whole file, which a power loss in the middle can damage. Inside a
  transaction it also undoes a file that grew.
- Transactions and atomic writes (the undo journal, [architecture.md](architecture.md#transactions))
  rely on one order: what was written before `ss_fclose()` returned is in storage
  before anything written after it. A port with a write cache must flush it in
  `ss_fclose()`. `ss_access(path, F_OK)` tells whether the journal exists, and
  `ss_delete_file()` of the journal is the commit, so it must be atomic (the file is
  there or it is not).
- Write timing: the MILENAGE SEQ files (`a100`–`a11f`) are updated on every
  AUTHENTICATE. A flash-backed port must sustain frequent small writes and must not
  defer them — a lost SEQ update can replay an authentication vector.

### Heap

Without `CONFIG_USE_SYSTEM_HEAP`, provide `void *port_malloc(size_t)` and
`void port_free(void *)`. `port_free(NULL)` must be a no-op — cleanup paths free
unconditionally ([`mem.h`](../include/open-uicc/softsim/mem.h)).

### Clock

`javacardx.framework.time.SysTime` of the Java Card VM asks
`uint64_t ss_port_uptime_us(void)` ([`utils.h`](../include/open-uicc/softsim/utils.h))
for the microseconds since power-up. Provide it where the platform has a clock; the
library's own definition is weak and answers 0, the host build counts from its first call
(`CLOCK_MONOTONIC`).

### Logging

With `CONFIG_USE_LOGS`, provide `ss_logp()` against
[`log.h`](../include/open-uicc/softsim/log.h) — the reference implementation
([`src/softsim/uicc/log.c`](../src/softsim/uicc/log.c)) is only compiled into test
builds, precisely so hosts write their own. Format strings use C99 length modifiers
(`%zu`); the printf behind your `ss_logp` must support them. Without the option,
`SS_LOGP` compiles to nothing and no symbol is needed.

### Crypto

Software AES is built in (`src/softsim/crypto`, constant time: no table lookups or branches on key or data, checked under valgrind by `tests/ct`). Two swap points:

- `CONFIG_EXTERNAL_CRYPTO_IMPL` — provide exactly the three functions of
  [`crypto.h`](../include/open-uicc/softsim/crypto.h): `ss_utils_aes_encrypt/decrypt`,
  `ss_utils_ota_calc_cc`. With `CONFIG_DISABLE_SMS` only `ss_utils_aes_encrypt` is
  referenced.
- `CONFIG_EXTERNAL_KEY_LOAD` — keep the software crypto, resolve key material through
  the weak `ss_load_key_external()`
  ([`ss_crypto_extension.h`](../include/open-uicc/utils/ss_crypto_extension.h)) so the
  filesystem can hold key *references* instead of keys. Current coverage: the AES and
  CC paths (not the MILENAGE K/OPc read from file `a001`).

## Storage backends

| | default | `CONFIG_COMPACT_STORAGE` |
|---|---|---|
| `<fid>` / `<fid>.def` encoding | ASCII hex text (white space in `.def` ignored) | raw binary |
| `FCP_MAX_LEN` | 1024 | 200 |
| intended host | unix filesystem | flash-backed embedded store |

One implementation, [`storage.c`](../src/softsim/storage.c), serves both encodings. It
reaches the host through the `ss_f*` functions of
[`fs.h`](../include/open-uicc/softsim/fs.h): [`fs.c`](../src/softsim/fs.c) is a POSIX
port, built unless `CONFIG_NO_DEFAULT_IMPL`; every function is weak. The storage path
(`storage_path`, `ss_storage_set_path()`, `ss_storage_get_path()`) lives in `storage.c`,
also weak.

Both address files as `storage_path + /3f00/7ff0/6f07(.def)` (32-bit proprietary FIDs
as 8 hex digits; `CONFIG_ALT_FILE_SEPARATOR` flattens the separators to `_`).

## Provisioning

- The [`files/`](../files) tree **is** the card: identity, keys, PINs and OTA keys are
  files (see [architecture.md](architecture.md#storage-stack)). Ship it to the target
  and point `ss_storage_set_path()` at it (default `./files`).
- Personalization: a hex `TAG|LEN|DATA` profile string (tags in
  [`ss_profile.h`](../include/open-uicc/utils/ss_profile.h)) fed to
  `ss_profile_provisioning()`
  ([`ss_provision.h`](../include/open-uicc/utils/ss_provision.h), needs
  `CONFIG_USE_UTILS`) overwrites ICCID, IMSI, keys and SMSP in an existing tree.
- ROM images: [`utils/tree.py`](../utils/tree.py) `c-array` renders `files/` into C
  arrays (binary flavor for the compact backend, hex for the default).
- Custom trees, access rules: an FCP's tag `8B` names a record of this tree's EF.ARR
  (`2f06` under the MF, `6f06` in the USIM). An FCP taken from another card keeps that
  card's record numbers, which mean something else here. `utils/tree.py list` shows
  which record each file uses, `utils/tree.py check` that every reference exists.
- Custom trees, SFIs: a command that addresses a file by SFI resolves it through the
  DF's `5f100001` registry ([architecture.md](architecture.md#storage-stack)), not
  through FCP tag `88`. Change both when you change one.
- Upgrades: a new library version does not migrate an existing tree. A fix to `files/`
  reaches a device only through a new tree or your own migration, so diff your
  tree against `files/` of the release you move to.
