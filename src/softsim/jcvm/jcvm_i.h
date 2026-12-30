/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Internal interfaces of the Java Card virtual machine (Java Card Platform
 * Virtual Machine Specification and Runtime Environment Specification,
 * Classic Edition 3.1).
 *
 *   jc_cap.c       the components of a CAP file (load file data block)
 *   jc_link.c      packages, classes, constant pool resolution, statics
 *   jc_heap.c      objects, arrays, transient memory, transactions, GC
 *   jc_store.c     the heap and the packages in storage (blobs)
 *   jc_interp.c    the byte code interpreter and the firewall
 *   jc_native.c    binding of the API methods implemented in C
 *   jc_lang.c      java.lang
 *   jc_framework.c javacard.framework
 *   jc_runtime.c   the runtime environment: loader, applets, APDU dispatch
 *
 * Words are 16 bits (int16_t); an int takes two words, the high word first
 * (lower stack index). References are 16-bit handles into the object table,
 * 0 is null.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <open-uicc/softsim/applet.h>
#include <open-uicc/softsim/mem.h>
#include "jc_api.h"

struct ss_toolkit;

#define JC_ALLOC(type, n) ((type *)SS_ALLOC_N(sizeof(type) * (size_t)(n)))

typedef int16_t jc_word;
typedef uint16_t jc_ref;

/* ------------------------------------------------------------------------
 * Limits
 * ---------------------------------------------------------------------- */

/* package slots of the API packages, then of loaded packages */
#define JC_API_SLOTS 32
#ifndef JC_MAX_LOADED
#define JC_MAX_LOADED 32
#endif
#define JC_MAX_PACKAGES (JC_API_SLOTS + JC_MAX_LOADED)
/* the package of the runtime's own classes (jc_native.c) */
#define JC_HIDDEN_SLOT (JC_API_SLOTS - 1)
#ifndef JC_MAX_OBJECTS
#define JC_MAX_OBJECTS 4096
#endif
/* bytes of persistent object data (headers and contents) */
#ifndef JC_HEAP_SIZE
#define JC_HEAP_SIZE (128 * 1024)
#endif
/* bytes of transient object contents */
#ifndef JC_TRANSIENT_SIZE
#define JC_TRANSIENT_SIZE 4096
#endif
#ifndef JC_STACK_WORDS
#define JC_STACK_WORDS 1024
#endif
#ifndef JC_MAX_FRAMES
#define JC_MAX_FRAMES 64
#endif
/* GlobalPlatform (jc_gp.c): CVM objects of PINs (key references '01' to
 * '08', '11', '81' to '88'), PINs a transaction may change through them,
 * the bytes kept for each (SS_PIN_CVM_SAVE_LEN) */
#define JC_GP_CVMS 17
#define JC_GP_UNDO 4
#define JC_GP_CVM_SAVE_LEN 23
/* SUCI calculators, one per USIM (jc_usim.c) */
#define JC_SUCI_MAX 4
/* bytes of persistent data a transaction can change (commit capacity) */
#ifndef JC_COMMIT_CAPACITY
#define JC_COMMIT_CAPACITY 4096
#endif
#ifndef JC_MAX_APPLETS
#define JC_MAX_APPLETS 32
#endif
/* logical channels the runtime knows of */
#define JC_CHANNELS 20

/* ------------------------------------------------------------------------
 * CAP file (jc_cap.c)
 * ---------------------------------------------------------------------- */

enum {
	JC_COMP_HEADER = 1,
	JC_COMP_DIRECTORY,
	JC_COMP_APPLET,
	JC_COMP_IMPORT,
	JC_COMP_CONSTANT_POOL,
	JC_COMP_CLASS,
	JC_COMP_METHOD,
	JC_COMP_STATIC_FIELD,
	JC_COMP_REF_LOCATION,
	JC_COMP_EXPORT,
	JC_COMP_DESCRIPTOR,
	JC_COMP_DEBUG,
	JC_COMP_STATIC_RESOURCES,
	JC_COMP_COUNT
};

#define JC_CAP_ACC_INT 0x01
#define JC_CAP_ACC_EXPORT 0x02
#define JC_CAP_ACC_APPLET 0x04
#define JC_CAP_ACC_EXTENDED 0x08

/* A component: its info item (after tag and size) */
struct jc_comp {
	const uint8_t *info;
	uint32_t len;
};

struct jc_cap {
	struct jc_comp comp[JC_COMP_COUNT];
	uint8_t format_major, format_minor;
	uint8_t flags;
	/* the package (compact format) or the first package (extended) */
	uint8_t aid[16];
	uint8_t aid_len;
	uint8_t major, minor;
	/* the package name of the Header Component (CAP 2.2), NULL if none */
	const uint8_t *name;
	uint8_t name_len;
	/* method component blocks (one for the compact format) */
	uint8_t n_blocks;
	const uint8_t *block[128];
	uint32_t block_len[128];
};

/* Split a load file data block into its components and check their
 * framing; returns 0 or a negative error */
int jc_cap_parse(struct jc_cap *cap, const uint8_t *data, size_t len);

/* ------------------------------------------------------------------------
 * Packages and classes (jc_link.c)
 * ---------------------------------------------------------------------- */

#define JC_CLASS_INTERFACE 0x08
#define JC_CLASS_SHAREABLE 0x04
#define JC_CLASS_REMOTE 0x02
/* runtime flags */
#define JC_CLASS_API 0x100
#define JC_CLASS_ABSTRACT 0x200

struct jc_pkg;
struct jc_vm;

typedef int (*jc_native_fn)(struct jc_vm *vm, jc_word *args, jc_word *ret);

/* An API class implemented in C: its methods by token */
struct jc_native_class {
	const struct jc_api_class *api;
	jc_native_fn *vt;
	jc_native_fn *st;
	uint8_t *vt_nret;
	uint8_t *st_nret;
	uint8_t *vt_nargs;
	uint8_t *st_nargs;
	/* words of native state at the start of an instance (beyond those of
	 * the superclasses), of which ref_count from ref_first are references */
	uint8_t cells;
	uint8_t ref_first, ref_count;
	/* an instance is created by the framework only (no new allowed) */
	bool no_new;
};

struct jc_iface_impl {
	struct jc_class *iface;
	uint8_t count;
	/* interface method token -> virtual method token */
	const uint8_t *index;
};

struct jc_class {
	struct jc_pkg *pkg;
	/* global id: package slot << 8 | index within the package */
	uint16_t id;
	uint16_t flags;
	/* public class token, 0xFF if none */
	uint8_t token;
	struct jc_class *super;
	/* offset of the class_info in the Class Component (loaded classes) */
	uint16_t offset;
	/* instance size in words with the superclasses, words declared here */
	uint16_t cells;
	uint16_t own_cells;
	uint8_t first_ref, ref_count;
	/* virtual method tables (loaded classes): entries in the CAP image */
	uint8_t pub_base, pub_count, pkg_base, pkg_count;
	const uint8_t *pub_tab;
	const uint8_t *pkg_tab;
	/* CAP 2.3: token mapping to the superclass, NULL for identity */
	const uint8_t *tokmap;
	uint8_t tokmap_len;
	uint8_t cap22_count;
	/* interfaces: implemented (class), superinterfaces (interface) */
	uint8_t n_ifaces;
	struct jc_iface_impl *ifaces;
	/* API classes */
	struct jc_native_class *nat;
	/* an interface's method count (for invokeinterface on API objects) */
	uint8_t if_count;
	/* loaded remote classes: the remote_interface_info; remote interfaces:
	 * the interface_name_info (Class Component, CAP 2.2) */
	const uint8_t *remote;
};

/* A method to run: byte code of a loaded package, or a native */
struct jc_target {
	struct jc_pkg *pkg;
	uint8_t block;
	uint16_t offset; /* of the method_info in the block */
	jc_native_fn fn;
	uint8_t nargs, nret;
	struct jc_class *cls; /* class whose table held it */
};

struct jc_applet_def {
	uint8_t aid[16];
	uint8_t aid_len;
	uint8_t block;
	uint16_t install_offset;
};

struct jc_pkg {
	bool used;
	bool api;
	/* persistent slot, also the context of its applets (slot + 1) */
	uint8_t slot;
	uint8_t aid[16];
	uint8_t aid_len;
	uint8_t major, minor;
	const struct jc_api_package *api_pkg;
	/* loaded packages: the CAP image and its components */
	uint8_t *image;
	size_t image_len;
	struct jc_cap cap;
	uint8_t n_imports;
	struct jc_pkg *imports[128];
	uint16_t n_classes;
	struct jc_class *classes;
	uint8_t n_applets;
	struct jc_applet_def applets[16];
	/* the signature pool of the Class Component (CAP 2.2) */
	const uint8_t *sig_pool;
	uint16_t sig_len;
	/* the static field image: a byte array object of the JCRE */
	jc_ref statics;
	uint16_t static_refs;
	/* package-wide flags: int support used */
	bool uses_int;
	/* the context of the package's code */
	uint8_t ctx;
	/* order of loading (packages are linked again in this order) */
	uint32_t seq;
	/* the executable modules of its applets */
	struct ss_applet_module *modules;
	/* Resources object and the arrays of the static resources */
	jc_ref resources;
	jc_ref resource_arrays;
};

/* find a package by AID (all of it) */
struct jc_pkg *jc_pkg_find(struct jc_vm *vm, const uint8_t *aid, size_t aid_len);
struct jc_class *jc_class_by_id(struct jc_vm *vm, uint16_t id);
/* the class of a class_ref of a package (internal offset or external) */
struct jc_class *jc_class_ref(struct jc_vm *vm, struct jc_pkg *pkg, uint16_t ref);
struct jc_class *jc_api_class(struct jc_vm *vm, const char *name);
/* Link a CAP image into a free package slot; takes ownership of image */
int jc_link_package(struct jc_vm *vm, uint8_t *image, size_t len, uint8_t slot, bool fresh, struct jc_pkg **out);
void jc_unlink_package(struct jc_vm *vm, struct jc_pkg *pkg);
/* the API packages (at start) */
int jc_link_api(struct jc_vm *vm);
struct jc_class *jc_api_class_at(struct jc_vm *vm, unsigned int idx);

/* subclass test, implements test, assignability for checkcast */
bool jc_class_is_subclass(const struct jc_class *c, const struct jc_class *of);
bool jc_class_implements(const struct jc_class *c, const struct jc_class *iface);
bool jc_class_assignable(const struct jc_class *c, const struct jc_class *t);

/* virtual method resolution (7.5.57.1): token in the hierarchy of c1 */
int jc_resolve_virtual(struct jc_vm *vm, struct jc_class *c, struct jc_class *c1, uint8_t token, struct jc_target *out);
int jc_resolve_interface(struct jc_vm *vm, struct jc_class *c, struct jc_class *iface, uint8_t token,
			 struct jc_target *out);
/* a static method of a constant pool entry or of an API class */
int jc_resolve_static_cp(struct jc_vm *vm, struct jc_pkg *pkg, const uint8_t *cpe, struct jc_target *out);
int jc_api_static(struct jc_vm *vm, const char *cls, const char *sig, struct jc_target *out);

/* constant pool entry i of a package (4 bytes), NULL if out of range */
const uint8_t *jc_cp_entry(const struct jc_pkg *pkg, uint16_t i);

/* the method_info at a target: flags, max_stack, nargs, max_locals, code */
struct jc_method_info {
	uint8_t flags, max_stack, nargs, max_locals;
	const uint8_t *code;
};
int jc_method_info(const struct jc_target *t, struct jc_method_info *mi);

/* ------------------------------------------------------------------------
 * Heap (jc_heap.c)
 * ---------------------------------------------------------------------- */

enum jc_obj_type {
	JC_T_FREE = 0,
	JC_T_INSTANCE = 1,
	/* the static field image of a package */
	JC_T_STATICS = 2,
	JC_T_BOOLEAN = 10,
	JC_T_BYTE = 11,
	JC_T_SHORT = 12,
	JC_T_INT = 13,
	JC_T_REFERENCE = 14,
};

/* memory of an object (JCSystem MEMORY_TYPE_*, CLEAR_ON_*) */
#define JC_MEM_PERSISTENT 0
#define JC_MEM_RESET 1
#define JC_MEM_DESELECT 2

/* object flags */
#define JC_OF_TEMP_ENTRY 0x01 /* temporary JCRE entry point */
#define JC_OF_PERM_ENTRY 0x02 /* permanent JCRE entry point */
#define JC_OF_GLOBAL 0x04 /* global array */
#define JC_OF_TX_NEW 0x08 /* created in the open transaction */
#define JC_OF_DEAD 0x10 /* created in an aborted transaction */
#define JC_OF_MARK 0x20 /* garbage collection */
#define JC_OF_VIEW 0x40 /* array view */
#define JC_OF_SENSITIVE 0x80 /* integrity sensitive array */
#define JC_OF_EXPORTED 0x80 /* instance: an exported remote object (RMI) */

/* the JCRE context; applet contexts are package slot + 1 */
#define JC_CTX_JCRE 0

struct jc_obj {
	uint8_t type;
	uint8_t mem;
	uint8_t flags;
	uint8_t ctx;
	/* instance: class id; reference array: component class id or 0 */
	uint16_t cls;
	/* array length, or the instance's words */
	uint16_t len;
	/* array view: the viewed array, offset and attributes */
	jc_ref view_of;
	uint16_t view_off;
	uint8_t view_attr;
	/* the contents: persistent in the heap block, transient in RAM */
	uint8_t *data;
	/* for clearing CLEAR_ON_DESELECT objects: the context that made them */
};

/* bytes of one element of an array type */
size_t jc_elem_size(uint8_t type);
struct jc_obj *jc_obj(struct jc_vm *vm, jc_ref r);
/* allocate; return 0 and set an exception (SystemException NO_RESOURCE or
 * NO_TRANSIENT_SPACE) on failure */
jc_ref jc_new_instance(struct jc_vm *vm, struct jc_class *cls, uint8_t ctx);
jc_ref jc_new_array(struct jc_vm *vm, uint8_t type, uint16_t len, uint16_t comp_cls, uint8_t mem, uint8_t ctx);
/* contents of an array (resolving views), element count */
uint8_t *jc_array_data(struct jc_vm *vm, struct jc_obj *o, uint16_t *len);
/* write to persistent memory with transaction logging: dst inside o's
 * contents */
int jc_heap_write(struct jc_vm *vm, struct jc_obj *o, uint8_t *dst, const uint8_t *src, size_t len, bool atomic);
void jc_heap_dirty(struct jc_vm *vm);
/* clear transient contents of reset, or of deselect for a context */
void jc_heap_clear_transient(struct jc_vm *vm, uint8_t mem, int ctx);
size_t jc_heap_available(struct jc_vm *vm, uint8_t mem);
int jc_heap_gc(struct jc_vm *vm);
bool jc_heap_ctx_referenced(struct jc_vm *vm, uint8_t ctx, int skip_slot);
/* transactions */
int jc_tx_begin(struct jc_vm *vm);
int jc_tx_commit(struct jc_vm *vm);
int jc_tx_abort(struct jc_vm *vm);
int jc_heap_init(struct jc_vm *vm);
void jc_heap_free_all(struct jc_vm *vm);
int16_t jc_get_short(const uint8_t *p);
void jc_put_short(uint8_t *p, int16_t v);

/* ------------------------------------------------------------------------
 * Storage (jc_store.c)
 * ---------------------------------------------------------------------- */

/* blob ids */
#define JC_BLOB_HEAP_A 0xCA000001u
#define JC_BLOB_HEAP_B 0xCA000002u
#define JC_BLOB_LOAD 0xCA000003u
/* the Global Services of the GlobalPlatform registry (jc_gp.c) */
#define JC_BLOB_GP_SERVICES 0xCA000004u
/* the SUCI calculators of uicc.usim.suci (jc_usim.c) */
#define JC_BLOB_SUCI 0xCA000005u
#define JC_BLOB_PKG(slot) (0xCA000100u + (slot))

int jc_store_load(struct jc_vm *vm);
int jc_store_save(struct jc_vm *vm);
/* save now if anything changed (a PIN try counter) */
void jc_store_flush(struct jc_vm *vm);

/* ------------------------------------------------------------------------
 * Interpreter (jc_interp.c)
 * ---------------------------------------------------------------------- */

struct jc_frame {
	struct jc_pkg *pkg;
	const uint8_t *block; /* the method component block of the code */
	const uint8_t *code; /* first byte code */
	const uint8_t *pc;
	jc_word *locals;
	jc_word *stack; /* operand stack base */
	jc_word *sp; /* next free word */
	uint8_t ctx;
	uint8_t prev_ctx;
	uint8_t nret;
	bool native_boundary; /* return ends a nested run */
};

/* exception classes thrown by the VM (java.lang, framework) */
enum jc_exc {
	JC_EXC_NONE = 0,
	JC_EXC_ARITHMETIC,
	JC_EXC_ARRAY_INDEX,
	JC_EXC_ARRAY_STORE,
	JC_EXC_CLASS_CAST,
	JC_EXC_INDEX,
	JC_EXC_NEGATIVE_SIZE,
	JC_EXC_NULL,
	JC_EXC_SECURITY,
	/* CardRuntimeException subclasses with a reason */
	JC_EXC_ISO,
	JC_EXC_APDU,
	JC_EXC_SYSTEM,
	JC_EXC_TRANSACTION,
	JC_EXC_PIN,
	JC_EXC_CARD_RUNTIME,
	JC_EXC_CARD,
	JC_EXC_USER,
	JC_EXC_CRYPTO,
	JC_EXC_UICC,
	JC_EXC_ADMIN,
	JC_EXC_TOOLKIT,
	JC_EXC_UICC_SYSTEM,
	JC_EXC_SUSPEND,
	JC_EXC_SUCI,
	JC_EXC_GEOLOCATION,
	JC_EXC_SIM_TOOLKIT,
	JC_EXC_SIM_VIEW,
	JC_EXC_SERVICE,
	/* the optional packages (jc_x.c) */
	JC_EXC_UTIL,
	JC_EXC_DATETIME,
	JC_EXC_TLV,
	JC_EXC_STRING,
	JC_EXC_COUNT
};

/* reasons of the framework's exceptions */
#define JC_SE_ILLEGAL_VALUE 1
#define JC_SE_NO_TRANSIENT_SPACE 2
#define JC_SE_ILLEGAL_TRANSIENT 3
#define JC_SE_ILLEGAL_AID 4
#define JC_SE_NO_RESOURCE 5
#define JC_SE_ILLEGAL_USE 6
#define JC_TE_IN_PROGRESS 1
#define JC_TE_NOT_IN_PROGRESS 2
#define JC_TE_BUFFER_FULL 3
#define JC_TE_INTERNAL_FAILURE 4
#define JC_TE_ILLEGAL_USE 5
#define JC_AE_ILLEGAL_USE 1
#define JC_AE_BUFFER_BOUNDS 2
#define JC_AE_BAD_LENGTH 3
#define JC_AE_IO_ERROR 4
#define JC_AE_NO_T0_GETRESPONSE 0xAA
#define JC_AE_T1_IFD_ABORT 0xAB
#define JC_AE_NO_T0_REISSUE 0xAC
#define JC_PE_ILLEGAL_VALUE 1
#define JC_PE_ILLEGAL_STATE 2

/* Run a method with args (words, this first for an instance method);
 * returns 0 with the result in ret, or -1 with vm->thrown set; JC_SUSPEND
 * when the thread of the applet waits (vm->suspendable) */
int jc_invoke(struct jc_vm *vm, const struct jc_target *t, const jc_word *args, uint8_t nargs, jc_word *ret,
	      uint8_t ctx);
/* What a native returns to suspend the thread of the applet (TS 102 241
 * ProactiveHandler.send(): the applet waits for the TERMINAL RESPONSE
 * while the card goes on); allowed when jc_can_suspend() */
#define JC_SUSPEND (-2)
bool jc_can_suspend(struct jc_vm *vm);
/* Resume the suspended thread: the native returns the words v (as many as
 * it returns), or throws exc (not JC_EXC_NONE) with reason; then as
 * jc_invoke() */
int jc_resume(struct jc_vm *vm, const jc_word *v, enum jc_exc exc, int16_t reason);
/* Drop the suspended thread (reset, its applet deleted) */
void jc_drop_suspended(struct jc_vm *vm);
/* throw a system exception (the JCRE's instance), returns -1 */
int jc_throw(struct jc_vm *vm, enum jc_exc e, int16_t reason);
int jc_throw_ref(struct jc_vm *vm, jc_ref exc);
/* firewall: may the current context use o (read/write an array, invoke a
 * method of an instance)? */
bool jc_fw_access(struct jc_vm *vm, const struct jc_obj *o);
bool jc_fw_access_from(struct jc_vm *vm, const struct jc_obj *o, uint8_t ctx);
/* references to a temporary entry point or temporary global array may not
 * be stored */
bool jc_fw_storable(struct jc_vm *vm, jc_ref r);
/* invoke virtual method token of an object (native helpers) */
int jc_call_virtual(struct jc_vm *vm, jc_ref obj, struct jc_class *c1, uint8_t token, const jc_word *args,
		    uint8_t nargs, jc_word *ret);

/* ------------------------------------------------------------------------
 * Natives (jc_native.c and the API files)
 * ---------------------------------------------------------------------- */

struct jc_native {
	const char *cls;
	/* name and descriptor; NULL for the class's state words (fn not NULL
	 * then: only the runtime makes instances, new is refused) */
	const char *sig;
	jc_native_fn fn;
	/* with sig NULL: the class's state words and its references */
	uint8_t cells;
	uint8_t ref_first, ref_count;
};

extern const struct jc_native jc_natives_lang[];
extern const struct jc_native jc_natives_framework[];
extern const struct jc_native jc_natives_apdu[];
extern const struct jc_native jc_natives_service[];
extern const struct jc_native jc_natives_keys[];
extern const struct jc_native jc_natives_engines[];
extern const struct jc_native jc_natives_cipher[];
extern const struct jc_native jc_natives_sign[];
/* a class of the runtime that is not part of the API: an implementation of
 * API interfaces, with virtual methods of its own after those of its API
 * superclass (jc_native.c lists them) */
struct jc_hidden_def {
	const char *name;
	const char *super;
	const char *ifaces[4];
	uint8_t vt_count;
	uint8_t n_methods;
	const struct jc_api_method *methods;
};
extern const struct jc_hidden_def jc_hidden_pinx;
extern const struct jc_hidden_def jc_hidden_pinx_pre;
extern const struct jc_hidden_def jc_hidden_keydes, jc_hidden_keyaes, jc_hidden_keyseed, jc_hidden_keyhmac,
	jc_hidden_keygeneric, jc_hidden_keyrsapublic, jc_hidden_keyrsaprivate, jc_hidden_keyrsacrt,
	jc_hidden_keydsapublic, jc_hidden_keydsaprivate, jc_hidden_keydhpublic, jc_hidden_keydhprivate,
	jc_hidden_keyecpublic, jc_hidden_keyecprivate, jc_hidden_keyecparams, jc_hidden_keyxecpublic,
	jc_hidden_keyxecprivate, jc_hidden_keysm4;
extern const struct jc_hidden_def jc_hidden_fileview, jc_hidden_adminfileview, jc_hidden_simview;
/* the SIMView objects of an applet back at the MF (jc_uicc.c), at its activation */
void jc_uicc_sim_activate(struct jc_vm *vm, int applet);
extern const struct jc_hidden_def jc_hidden_tkedit, jc_hidden_tkberedit, jc_hidden_tkpro, jc_hidden_tkprsp,
	jc_hidden_tkenv, jc_hidden_tkenvrsp, jc_hidden_tkreg, jc_hidden_tktcap, jc_hidden_gpreg, jc_hidden_gpsc,
	jc_hidden_gpcvm, jc_hidden_gpopen, jc_hidden_geoloc, jc_hidden_geoinfo, jc_hidden_gphttp;
extern const struct jc_native jc_natives_uicc[];
extern const struct jc_native jc_natives_toolkit[];
extern const struct jc_native jc_natives_gp[];
extern const struct jc_native jc_natives_usim[];
/* the optional packages: javacardx.framework.util, .util.intx, .math,
 * .time, javacardx.security.util (jc_x.c) */
extern const struct jc_native jc_natives_x[];
/* javacardx.framework.tlv (jc_tlv.c), javacardx.framework.string
 * (jc_string.c) */
extern const struct jc_native jc_natives_tlv[];
extern const struct jc_native jc_natives_string[];
/* JCSystem.makeTransient<type>Array, makeArrayView of a type for other
 * classes (jc_framework.c) */
int jc_make_transient_array(struct jc_vm *vm, jc_word *a, jc_word *r, uint8_t type);
int jc_make_array_view(struct jc_vm *vm, jc_word *a, jc_word *r, uint8_t type);
/* the TLV list of a ViewHandler as an FCP template (or BER-TLV) */
/* the CAT Runtime Environment (jc_toolkit.c): trigger an applet; a status
 * word to answer with (> 0), 0 when it returned, -1 on an uncaught
 * exception, JC_SUSPEND when it waits for a TERMINAL RESPONSE */
int jc_tk_trigger(struct jc_vm *vm, int applet, struct ss_toolkit *tk);
/* resume the waiting applet with the TERMINAL RESPONSE of tk; as
 * jc_tk_trigger() */
int jc_tk_resume(struct jc_vm *vm, struct ss_toolkit *tk);
/* the callback of ProactiveHandler.send() (jc_runtime.c) */
void jc_tk_response(const uint8_t *aid, size_t aid_len, struct ss_toolkit *tk);
/* ProactiveHandler.send() of a proactive command (COMPREHENSION-TLVs,
 * command details first) by the triggered applet: JC_SUSPEND, or -1 with
 * a ToolkitException */
int jc_tk_send(struct jc_vm *vm, const uint8_t *tlvs, size_t len);
/* the end of a trigger or of the waiting applet: no handler available */
void jc_tk_done(struct jc_vm *vm);
/* a session ends or an applet is deleted (-1: all) */
void jc_tk_forget(struct jc_vm *vm, int applet);
/* the objects of the toolkit for the garbage collection */
void jc_tk_roots(struct jc_vm *vm, void (*cb)(void *arg, jc_ref r), void *arg);
/* the C view of a FileView object of the runtime, or an exception */
struct ss_fileview *jc_uicc_view(struct jc_vm *vm, jc_ref obj);
int jc_tk_handler_bytes(struct jc_vm *vm, jc_ref h, uint8_t *buf, size_t max, size_t *len);
void jc_uicc_freed(struct jc_vm *vm, jc_ref r);
void jc_uicc_clear(struct jc_vm *vm, uint8_t mem, int ctx);
void jc_uicc_exit(struct jc_vm *vm);
extern const struct jc_hidden_def jc_hidden_md, jc_hidden_imd, jc_hidden_rd, jc_hidden_ck, jc_hidden_cipher,
	jc_hidden_aead, jc_hidden_ka, jc_hidden_sig;
int jc_no_new(struct jc_vm *vm, jc_word *args, jc_word *ret);
const char *jc_exc_class_name(enum jc_exc e);

int jc_native_bind(struct jc_vm *vm);
/* the native state of an instance of an API class (its first word), NULL
 * if r is not an instance of it */
uint8_t *jc_native_state(struct jc_vm *vm, jc_ref r, struct jc_class *api);
/* argument helpers */
static inline jc_ref jc_arg_ref(const jc_word *a, int i)
{
	return (jc_ref)a[i];
}
static inline int32_t jc_arg_int(const jc_word *a, int i)
{
	return (int32_t)((uint32_t)(uint16_t)a[i] << 16 | (uint16_t)a[i + 1]);
}
static inline void jc_ret_int(jc_word *r, int32_t v)
{
	r[0] = (jc_word)(v >> 16);
	r[1] = (jc_word)v;
}
/* a byte array argument accessible to the caller for reading (JC_ACC_READ)
 * and/or writing (JC_ACC_WRITE), or an exception */
#define JC_ACC_READ 0x01
#define JC_ACC_WRITE 0x02
int jc_byte_array(struct jc_vm *vm, jc_ref r, int access, uint8_t **data, uint16_t *len, struct jc_obj **obj);
/* any array: its element type (JC_T_*), data and length */
int jc_any_array(struct jc_vm *vm, jc_ref r, int access, uint8_t **data, uint16_t *len, struct jc_obj **obj);
/* check offset/length against an array length (ArrayIndexOutOfBounds) */
int jc_check_range(struct jc_vm *vm, int32_t off, int32_t len, uint16_t alen);

/* ------------------------------------------------------------------------
 * Runtime (jc_runtime.c): applets and the APDU
 * ---------------------------------------------------------------------- */

struct jc_applet {
	bool used;
	uint8_t aid[16];
	uint8_t aid_len;
	jc_ref obj; /* the Applet instance, its AID object */
	jc_ref aid_obj;
	uint8_t pkg_slot;
};

/* APDU states (javacard.framework.APDU) */
#define JC_APDU_INITIAL 0
#define JC_APDU_PARTIAL_INCOMING 1
#define JC_APDU_FULL_INCOMING 2
#define JC_APDU_OUTGOING 3
#define JC_APDU_OUTGOING_LENGTH_KNOWN 4
#define JC_APDU_PARTIAL_OUTGOING 5
#define JC_APDU_FULL_OUTGOING 6
#define JC_APDU_ERROR_NO_T0_GETRESPONSE (-1)
#define JC_APDU_ERROR_T1_IFD_ABORT (-2)
#define JC_APDU_ERROR_IO (-3)
#define JC_APDU_ERROR_NO_T0_REISSUE (-4)

#define JC_APDU_BUF 261
/* largest Nc, Ne of an applet with extended length (RES 9.4.4.1) */
#define JC_APDU_EXT_MAX 32767

struct jc_apdu_state {
	int8_t state;
	/* the command */
	uint8_t channel;
	uint16_t lc, le_max; /* Nc, Ne */
	uint16_t received; /* data bytes in the buffer, from offset 5 */
	uint16_t out_len; /* setOutgoingLength */
	uint16_t sent;
	bool no_chaining;
	bool selecting;
	bool extended;
	/* the output length that BasicService.setOutputLength() set (256
	 * too) */
	uint16_t svc_len;
	/* the response collected */
	uint8_t *rsp;
	size_t rsp_max, rsp_len;
	const uint8_t *in;
	size_t in_len;
};

struct jc_vm {
	bool ready;
	/* packages: API first, then loaded ones by slot */
	struct jc_pkg pkgs[JC_MAX_PACKAGES];
	uint8_t n_api;
	/* objects */
	struct jc_obj *objs; /* JC_MAX_OBJECTS entries, [0] unused */
	uint8_t *heap; /* persistent contents */
	size_t heap_used;
	uint8_t *transient; /* transient contents */
	size_t transient_used;
	bool dirty;
	bool gc_requested;
	/* transaction */
	uint8_t tx_depth;
	uint8_t *tx_log;
	size_t tx_used;
	/* interpreter */
	jc_word *stack;
	struct jc_frame *frames;
	int n_frames;
	uint8_t ctx; /* current context */
	/* the context of the caller of a native (the native runs in the
	 * context of the object it is a method of) */
	uint8_t caller_ctx;
	jc_ref thrown; /* pending exception */
	/* the JCRE's exception instances */
	jc_ref sys_exc[JC_EXC_COUNT];
	/* applets */
	struct jc_applet applets[JC_MAX_APPLETS];
	int8_t active[JC_CHANNELS]; /* applet selected on each channel, -1 */
	int8_t current_applet; /* the one processing */
	/* registration during install */
	int8_t installing_slot;
	bool installed;
	const uint8_t *install_aid;
	uint8_t install_aid_len;
	/* the APDU object and its buffer */
	jc_ref apdu_obj;
	jc_ref apdu_buf;
	struct jc_apdu_state apdu;
	/* previous context of the current method (getPreviousContextAID) */
	uint8_t prev_ctx;
	/* load in progress */
	uint8_t load_aid[16];
	uint8_t load_aid_len;
	uint8_t *load_buf;
	size_t load_len;
	bool loading;
	uint32_t next_seq;
	/* selection */
	bool reselecting;
	uint32_t epoch;
	int8_t last_deselected[JC_CHANNELS];
	/* the state of the cryptographic engines (jc_crypto.h) */
	struct jc_engine *engines;
	/* the views of uicc.access (jc_uicc.c) */
	struct jc_fview *fviews;
	/* the volatile byte array of UICCPlatform (jc_toolkit.c) */
	jc_ref volatile_buf;
	/* natives running, one inside the other */
	uint8_t native_depth;
	/* the call being run may suspend (an applet triggered by the CAT
	 * Runtime Environment with no other frames below) */
	bool suspendable;
	/* the suspended thread: the frames from depth, the invoke
	 * instruction, the words the native returns */
	struct {
		bool on;
		int depth;
		const uint8_t *ipc;
		uint8_t nret;
	} susp;
	/* an exception thrown at the resumption, at this invoke */
	const uint8_t *resume_ipc;
	/* uicc.toolkit (jc_toolkit.c): the handle of the trigger, the applet
	 * triggered or waiting, the system handlers and their availability
	 * while it waits, the ToolkitInterface objects of the session */
	struct ss_toolkit *tk;
	int8_t tk_applet;
	int8_t tk_wait;
	jc_ref tk_h[9];
	uint8_t tk_avail;
	/* a method of sim.toolkit of 3GPP TS 43.019 is running (its
	 * exceptions are those of sim.toolkit), the applet waits in its
	 * ProactiveHandler.send() */
	uint8_t tk_sim;
	bool tk_wait_sim;
	jc_ref tk_sio[JC_MAX_APPLETS];
	/* SUSPEND UICC (jc_runtime.c): suspended, a reset since, RESUME
	 * going on */
	bool uicc_suspended;
	bool uicc_reset;
	bool uicc_resuming;
	/* the output buffer of Personalization.processData() (jc_runtime.c) */
	jc_ref gp_out;
	/* the SecureChannel object (jc_gp.c) */
	jc_ref gp_sc;
	/* the Global Service of the OPEN and the CVM objects of the PINs, by
	 * jc_gp_cvm_slot() (jc_gp.c) */
	jc_ref gp_open;
	/* the HTTPAdministration and AdministrationSession object of the
	 * OPEN (GP Amendment B 4) */
	jc_ref gp_http;
	jc_ref gp_cvm[JC_GP_CVMS];
	/* the PINs as they were before a change through a CVM in the open
	 * transaction (jc_gp.c) */
	struct {
		bool used;
		uint8_t key_ref;
		uint8_t saved[JC_GP_CVM_SAVE_LEN];
	} gp_undo[JC_GP_UNDO];
	/* uicc.usim.geolocation (jc_usim.c): the waiting applet sent a
	 * Geographical Location Request; the listener of the request that
	 * waits for the Geographical Location Reporting, and its applet */
	bool geo_wait;
	jc_ref geo_listener;
	int8_t geo_applet;
	/* the SUCI calculator of each USIM (jc_usim.c) */
	struct {
		uint8_t aid_len;
		uint8_t aid[16];
		jc_ref calc;
	} suci[JC_SUCI_MAX];
	/* heap image: the copy holding the newest one, its sequence number */
	uint8_t store_copy;
	uint32_t store_seq;
};

extern struct jc_vm jc_vm;

/* the applet index of an AID, -1 */
int jc_applet_find(struct jc_vm *vm, const uint8_t *aid, size_t aid_len);
/* register the applet being installed (Applet.register) */
int jc_applet_register(struct jc_vm *vm, jc_ref applet, const uint8_t *aid, size_t aid_len);
/* the class of an object (instances; arrays have none) */
struct jc_class *jc_obj_class(struct jc_vm *vm, const struct jc_obj *o);
/* an AID object (javacard.framework.AID) of the JCRE */
jc_ref jc_new_aid(struct jc_vm *vm, const uint8_t *aid, size_t len, uint8_t ctx, bool entry_point);
/* applets of a context are active on a channel */
bool jc_ctx_active(struct jc_vm *vm, uint8_t ctx);
/* the applet of a context (the current one, the one being installed) */
int jc_ctx_applet(struct jc_vm *vm, uint8_t ctx);
uint8_t jc_applet_ctx(struct jc_vm *vm, int applet);
int jc_assigned_channel(struct jc_vm *vm);
bool jc_int_supported(void);
size_t jc_aid_bytes(struct jc_vm *vm, jc_ref aid, uint8_t *out);
int jc_applet_shareable(struct jc_vm *vm, jc_ref server_aid, int8_t param, jc_word *r);
/* the same for applet index server */
int jc_applet_shareable_at(struct jc_vm *vm, int server, int8_t param, jc_word *r);
/* GlobalPlatform (jc_gp.c): the Global Service Parameters ('CB' in 'EF')
 * of an INSTALL, checked ('6A80') and recorded for the new applet; the
 * services of a deleted applet; the end of a transaction (the PINs changed
 * in it put back if aborted) */
uint16_t jc_gp_install_check(const uint8_t *params, size_t len);
int jc_gp_install_record(const uint8_t *aid, size_t aid_len, const uint8_t *params, size_t len);
void jc_gp_forget(const uint8_t *aid, size_t aid_len);
uint16_t jc_gp_update_services(const uint8_t *aid, size_t aid_len, const uint8_t *names, size_t len);
void jc_gp_tx_end(struct jc_vm *vm, bool abort);
/* uicc.usim (jc_usim.c): the SUCI calculators from storage, the start and
 * the end of GET IDENTITY calling them, those of a context without applets
 * dropped */
void jc_usim_load(struct jc_vm *vm);
void jc_usim_start(struct jc_vm *vm, bool on);
void jc_usim_forget(struct jc_vm *vm, uint8_t ctx);
/* the TERMINAL RESPONSE of a Geographical Location Request: its general
 * result, -1 for none; the exception to resume the applet with */
enum jc_exc jc_usim_geo_result(struct jc_vm *vm, int result, int16_t *reason);
/* a new card session: no request waits */
void jc_usim_reset(struct jc_vm *vm);
/* the end of an entry of the runtime (jc_runtime.c): a transaction left
 * open aborted, garbage collected, the heap saved */
void jc_runtime_end(struct jc_vm *vm);
/* javacard.framework.Resources */
int jc_resources(struct jc_vm *vm, jc_word *r);
int jc_resource_size(struct jc_vm *vm, jc_ref res, int16_t id, jc_word *r);
int jc_resource_view(struct jc_vm *vm, jc_ref res, int16_t id, int16_t off, int16_t len, jc_word *r);
