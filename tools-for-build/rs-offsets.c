/*
 * Emit the struct offsets and sizes that the Rust parts of the runtime
 * need, as #define lines on stdout, for rs/build.rs to parse into Rust
 * constants (see the generated genesis/rust-offsets.h).
 *
 * Why a C program rather than parsing the headers from Rust: the
 * layouts of struct thread and friends come from Lisp's defstruct via
 * genesis, complete with whatever padding the C compiler chose.  Asking
 * the compiler for offsetof is the only way to be sure the numbers are
 * right, and it also means a renamed field breaks this build rather
 * than silently producing a wrong constant.
 *
 * This is a build tool, like grovel-headers.c: it is not part of the
 * runtime library.
 */

/*
 * This software is part of the SBCL system. See the README file for
 * more information.
 *
 * This software is derived from the CMUCL system, which was
 * written at Carnegie Mellon University and released into the
 * public domain. The software is in the public domain and is
 * provided with absolutely no warranty. See the COPYING and CREDITS
 * files for more information.
 */


#define _GNU_SOURCE
#include <limits.h> /* PATH_MAX */
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <signal.h>
#include <sys/mman.h>
#include <elf.h> /* MADV_GUARD_INSTALL, where the kernel has it */

#include "genesis/sbcl.h"
#include "genesis/brothertree.h"
#include "code.h"
#include "genesis/closure.h"
#include "genesis/cons.h"
#include "genesis/arena.h"
#include "genesis/compiled-debug-info.h"
#include "genesis/defstruct-description.h"
#include "genesis/vector.h"
#include "genesis/gc-tables.h"
#include "genesis/instance.h"
#include "genesis/package.h"
#include "genesis/sap.h"
#include "genesis/weak-pointer.h"
#include "genesis/split-ordered-list.h"
#include "genesis/thread.h"
#include "genesis/unwind-block.h"
#include "genesis/static-symbols.h"
#include "genesis/hash-table.h"
#include "crash-dump.h"
#include "genesis/instance.h"
#include "genesis/symbol.h"
#include "genesis/static-symbols.h"
#include "genesis/tagnames.h"
#include "lispregs.h"
#include "os.h"
#include "linux-os.h"
#include "interrupt.h"
#include <ucontext.h>
#include "elfcore-arch.h"
#include "gc.h"
#include "thread.h"
#include "core.h"
#include "os.h"
#include "runtime.h"


#define OFFSET(type, field)                                             \
    printf("#define RUST_OFFSET_%s__%s %lu\n", #type, #field,            \
           (unsigned long)offsetof(struct type, field))
#define SIZEOF(type)                                                    \
    printf("#define RUST_SIZEOF_%s %lu\n", #type, (unsigned long)sizeof(struct type))

/* Emit a C string array (which the genesis headers terminate with NULL) as
 * a Rust array of CStr literals, stopping at the terminator: the printer
 * passes the count explicitly, as the C call sites do. */
static size_t string_array_length(const char *const *array, size_t count)
{
    size_t n = 0;
    while (n < count && array[n])
        n++;
    return n;
}
static void emit_string_array(const char *rust_name, char **array, size_t count)
{
    printf("pub const %s: [&core::ffi::CStr; %lu] = [", rust_name,
           (unsigned long)count);
    for (size_t i = 0; i < count; i++)
        printf("%sc\"%s\"", i ? ", " : "", array[i]);
    printf("];\n");
}
static void emit_const_string_array(const char *rust_name,
                                    const char *const *array, size_t count)
{
    printf("pub const %s: [&core::ffi::CStr; %lu] = [", rust_name,
           (unsigned long)count);
    for (size_t i = 0; i < count; i++)
        printf("%sc\"%s\"", i ? ", " : "", array[i]);
    printf("];\n");
}
#define EMIT_STRING_ARRAY(rust_name, name)                              \
    emit_string_array(#rust_name, name,                                    \
                      string_array_length((const char *const *)name,       \
                                          sizeof(name) / sizeof(name[0])))
#define EMIT_CONST_STRING_ARRAY(rust_name, name)                        \
    emit_const_string_array(#rust_name, name,                              \
                            string_array_length(name,                      \
                                                sizeof(name) / sizeof(name[0])))

int main(void)
{
    /* dynbind.c: the binding stack lives in struct thread, and each
     * entry is a struct binding. */
    OFFSET(thread, binding_stack_pointer);
    OFFSET(thread, binding_stack_start);
    OFFSET(binding, value);
    OFFSET(binding, symbol);
    SIZEOF(binding);

    /* os-common.c: the sizes and flags it initializes its variables from
     * (C macros, overridable by CFLAGS), and the thread fields its stack
     * predicates read. */
    printf("#define RUST_DEFAULT_CONTROL_STACK_SIZE %d\n", DEFAULT_CONTROL_STACK_SIZE);
    printf("#define RUST_BINDING_STACK_SIZE %d\n", BINDING_STACK_SIZE);
    printf("#define RUST_ALIEN_STACK_SIZE %d\n", ALIEN_STACK_SIZE);
    printf("#define RUST_INSTALL_SIG_MEMORY_FAULT_HANDLER %d\n",
           INSTALL_SIG_MEMORY_FAULT_HANDLER);
#ifdef ADDRESS_SANITIZER
    printf("#define RUST_ADDRESS_SANITIZER 1\n");
#else
    printf("#define RUST_ADDRESS_SANITIZER 0\n");
#endif
    /* monitor.c: the layout and hash-table fields its dump commands read. */
    OFFSET(layout, clos_hash);
    OFFSET(layout, invalid);
    printf("#define RUST_LAYOUT_LAYOUT_ID %d\n", LAYOUT_LAYOUT_ID);
    OFFSET(hash_table, sw__hash_fun_state);
    OFFSET(hash_table, pairs);
    OFFSET(hash_table, index_vector);
    OFFSET(hash_table, next_vector);
    OFFSET(hash_table, hash_vector);
    OFFSET(hash_table, test_fun);
    OFFSET(hash_table, hash_fun);
    OFFSET(hash_table, _count);
    OFFSET(hash_table, smashed_cells);

    /* ldb.c: the crash dump's preamble, which rs/src/ldb.rs reads. */
    printf("#define RUST_SIZEOF_OS_CONTEXT %lu\n", (unsigned long)sizeof(os_context_t));
    printf("#define RUST_LISP_LINKAGE_SPACE_SIZE %lu\n",
           (unsigned long)LISP_LINKAGE_SPACE_SIZE);
    printf("#define RUST_ALIEN_LINKAGE_SPACE_SIZE %d\n", ALIEN_LINKAGE_SPACE_SIZE);
    /* x86-64-arch.c: the two static symbols whose value slots it writes,
     * and the size of the trailer constants block. */
    printf("#define RUST_N_PROFILE_SITES_VALUE_OFFSET %lu\n",
           (unsigned long)((lispobj)N_PROFILE_SITES - LOWTAG_MASK - STATIC_SPACE_START
                           + offsetof(struct symbol, value)));
    printf("#define RUST_CALLBACK_WRAPPER_TRAMPOLINE_VALUE_OFFSET %lu\n",
           (unsigned long)((lispobj)CALLBACK_WRAPPER_TRAMPOLINE - LOWTAG_MASK - STATIC_SPACE_START
                           + offsetof(struct symbol, value)));
    printf("#define RUST_SIZEOF_static_trailer_constants %lu\n",
           (unsigned long)sizeof(struct static_trailer_constants));
    printf("#define RUST_STARTING_THREADS_VALUE_OFFSET %lu\n",
           (unsigned long)((lispobj)STARTING_THREADS - LOWTAG_MASK - STATIC_SPACE_START
                           + offsetof(struct symbol, value)));
    printf("#define RUST_STATIC_SPACE_OBJECTS_OFFSET %lu\n",
           (unsigned long)STATIC_SPACE_OBJECTS_OFFSET);
    printf("#define RUST_STATE_DEAD %d\n", STATE_DEAD);
    /* runtime.c's startup driver installs its interrupt handlers by these
     * numbers, which come from the OS headers rather than from a guess. */
    printf("#define RUST_SIG_STOP_FOR_GC %d\n", SIG_STOP_FOR_GC);
    printf("#define RUST_SIGURG %d\n", SIGURG);
    printf("#define RUST_REG_SP %d\n", reg_SP);
    /* struct page and struct fixedobj_page come with gc.h; the crash dump's
     * writer measures the page table by them, and the stack scan asks whether
     * a page holds code. */
    printf("#define RUST_SIZEOF_PAGE %lu\n", (unsigned long)sizeof(struct page));
    printf("#define RUST_OFFSET_page__type %lu\n",
           (unsigned long)offsetof(struct page, type));
    printf("#define RUST_PAGE_TYPE_MASK %d\n", PAGE_TYPE_MASK);
    printf("#define RUST_PAGE_TYPE_CODE %d\n", PAGE_TYPE_CODE);
    printf("#define RUST_PAGE_TYPE_CONS %d\n", PAGE_TYPE_CONS);
    printf("#define RUST_PAGE_TYPE_MIXED %d\n", PAGE_TYPE_MIXED);
    printf("#define RUST_SIZEOF_FIXEDOBJ_PAGE %lu\n",
           (unsigned long)sizeof(struct fixedobj_page));
    printf("#define RUST_SIZEOF_thread %lu\n", (unsigned long)sizeof(struct thread));
    /* runtime.c: the startup driver returns one struct and stores another. */
    printf("#define RUST_SIZEOF_INITFUNCTIONS %lu\n", (unsigned long)sizeof(struct initfunctions));
    /* os-common.c: the semaphore type, and where a signal context keeps the
     * program counter - asked of the same macro the runtime uses, so that
     * this does not have to name the field. */
    printf("#define RUST_SIZEOF_sem_t %lu\n", (unsigned long)sizeof(os_sem_t));
    /* os-common.c's ELF core writer: the sizes and ABI constants that decide
     * what goes on disk, taken from the system's own elf.h. */
    printf("#define RUST_SIZEOF_ELF64_EHDR %lu\n", (unsigned long)sizeof(Elf64_Ehdr));
    printf("#define RUST_SIZEOF_ELF64_SHDR %lu\n", (unsigned long)sizeof(Elf64_Shdr));
    printf("#define RUST_SIZEOF_ELF64_SYM %lu\n", (unsigned long)sizeof(Elf64_Sym));
    printf("#define RUST_SIZEOF_ELF64_RELA %lu\n", (unsigned long)sizeof(Elf64_Rela));
    printf("#define RUST_ELF_MACHINE %d\n", ELF_MACHINE);
    printf("#define RUST_OUR_RELOC_KIND %d\n", OUR_RELOC_KIND);
    printf("#define RUST_CORE_ALIGNMENT %d\n", CORE_ALIGNMENT);
    printf("#define RUST_ELF_ST_INFO_GLOBAL_NOTYPE %d\n",
           ELF64_ST_INFO(STB_GLOBAL, STT_NOTYPE));
    printf("#define RUST_SHN_UNDEF %d\n", SHN_UNDEF);
    printf("#define RUST_SHT_PROGBITS %d\n", SHT_PROGBITS);
    printf("#define RUST_SHT_SYMTAB %d\n", SHT_SYMTAB);
    printf("#define RUST_SHT_STRTAB %d\n", SHT_STRTAB);
    printf("#define RUST_SHT_RELA %d\n", SHT_RELA);
    printf("#define RUST_SHF_WRITE %d\n", SHF_WRITE);
    printf("#define RUST_SHF_ALLOC %d\n", SHF_ALLOC);
    printf("#define RUST_SHF_GNU_RETAIN %d\n", SHF_GNU_RETAIN);
    printf("#define RUST_ET_REL %d\n", ET_REL);
    printf("#define RUST_EV_CURRENT %d\n", EV_CURRENT);
    printf("#define RUST_ELFCLASS64 %d\n", ELFCLASS64);
    printf("#define RUST_ELFDATA2LSB %d\n", ELFDATA2LSB);
    printf("#define RUST_OFFSET_os_context_pc %lu\n",
           (unsigned long)((char*)&OS_CONTEXT_PC(((os_context_t*)0)) - (char*)0));
    printf("#define RUST_SIZEOF_TIMESPEC %lu\n", (unsigned long)sizeof(struct timespec));
    OFFSET(thread, prev);
    printf("#define RUST_SIZEOF_CRASH_PREAMBLE %zu\n", sizeof(struct crash_preamble));
    printf("#define RUST_SIZEOF_CRASH_THREAD_PREAMBLE %zu\n",
           sizeof(struct crash_thread_preamble));

    OFFSET(thread, control_stack_start);
    OFFSET(thread, control_stack_end);
    OFFSET(thread, alien_stack_start); /* binding_stack_start is above */
    OFFSET(thread, next);

    /* print.c: the dyndebug flags (read by odxprint in C, set from the Rust
     * dyndebug_init), and the fields the printer's accessors read. */
    OFFSET(dyndebug_config, dyndebug_gencgc_verbose);
    OFFSET(dyndebug_config, dyndebug_safepoints);
    OFFSET(dyndebug_config, dyndebug_seh);
    OFFSET(dyndebug_config, dyndebug_misc);
    OFFSET(dyndebug_config, dyndebug_pagefaults);
    OFFSET(dyndebug_config, dyndebug_io);
    OFFSET(dyndebug_config, dyndebug_runtime_link);
    OFFSET(dyndebug_config, dyndebug_backtrace_when_lost);
    OFFSET(dyndebug_config, dyndebug_sleep_when_lost);
    SIZEOF(dyndebug_config);
    OFFSET(cons, car);
    OFFSET(cons, cdr);
    /* print.c: the printer's LISP_T comparison, and the instance slots. */
    OFFSET(instance, slots);
    OFFSET(fdefn, name);
    OFFSET(classoid, name);
    OFFSET(layout, classoid);
    OFFSET(layout, _info);
    OFFSET(defstruct_description, slots);
    OFFSET(defstruct_slot_description, bits);
    OFFSET(simple_fun, header);
    /* monitor.c: what the command layer reads directly now that its C
     * shims are gone - the thread's stacks and allocation regions, its
     * catch blocks, a hash table's flags, and the TLS offsets. */
    OFFSET(thread, os_thread);
    OFFSET(thread, state_word);
    OFFSET(thread, lisp_thread);
    OFFSET(thread, boxed_tlab);
    OFFSET(thread, cons_tlab);
    OFFSET(thread, symbol_tlab);
    OFFSET(thread, mixed_tlab);
    OFFSET(thread, sys_cons_tlab);
    OFFSET(thread, sys_mixed_tlab);
    OFFSET(thread, slow_path_allocs);
    OFFSET(alloc_region, start_addr);
    OFFSET(alloc_region, end_addr);
    OFFSET(alloc_region, free_pointer);
    SIZEOF(alloc_region);
    OFFSET(catch_block, uwp);
    OFFSET(catch_block, cfp);
    OFFSET(catch_block, entry_pc);
    OFFSET(catch_block, previous_catch);
    OFFSET(catch_block, tag);
    OFFSET(thread_instance, _name);
    OFFSET(fdefn, fun);
    OFFSET(hash_table, uw_flags);
    /* backtrace.c: the debug-info fields its name lookup walks, and the
     * package name printed for a symbol. */
    OFFSET(compiled_debug_info, name);
    OFFSET(compiled_debug_info, contexts);
    OFFSET(compiled_debug_info, fun_map);
    OFFSET(compiled_debug_info, eh_locs);
    OFFSET(compiled_debug_info, rest);
    OFFSET(package, _name);
    printf("#define RUST_TLS_FREE_INTERRUPT_CONTEXT_INDEX %d\n",
           FREE_INTERRUPT_CONTEXT_INDEX_tlsindex);
    printf("#define RUST_TLS_CURRENT_CATCH_BLOCK %d\n", CURRENT_CATCH_BLOCK_tlsindex);

    /* print.c: the symbol and fdefn fields the printer reads for names,
     * packages, linkage and TLS, and the constant LISP_T. */
    OFFSET(symbol, fdefn);
    OFFSET(fdefn, bits);
    OFFSET(verify_state, err_objs);
    /* LISP_T is static_space_start + 0xFFF1F, and static space moves, so
     * only the offset is a constant. */
    printf("#define RUST_LISP_T_OFFSET %lu\n", (uword_t)0xFFF1F);
    printf("#define RUST_N_LINKAGE_INDEX_BITS %d\n", N_LINKAGE_INDEX_BITS);
#if defined LISP_FEATURE_SB_THREAD
# ifdef LISP_FEATURE_64_BIT
#  ifdef LISP_FEATURE_LITTLE_ENDIAN
    /* tls_index_of(): ((unsigned int*)symbol)[1], i.e. the top half of the
     * header word. */
    printf("#define RUST_SYMBOL_TLS_INDEX_OFFSET 4\n");
    printf("#define RUST_SYMBOL_TLS_INDEX_SHIFT 0\n");
    printf("#define RUST_SYMBOL_TLS_INDEX_WIDTH 32\n");
#  else
    printf("#define RUST_SYMBOL_TLS_INDEX_OFFSET 0\n");
    printf("#define RUST_SYMBOL_TLS_INDEX_SHIFT 32\n");
    printf("#define RUST_SYMBOL_TLS_INDEX_WIDTH 32\n");
#  endif
# else
    printf("#define RUST_SYMBOL_TLS_INDEX_OFFSET %d\n", (int)offsetof(struct symbol, tls_index));
    printf("#define RUST_SYMBOL_TLS_INDEX_SHIFT 0\n");
    printf("#define RUST_SYMBOL_TLS_INDEX_WIDTH 32\n");
# endif
#endif
    /* symbol_package_id(): an unaligned 16-bit load where the header keeps
     * the package id on this build. */
#ifdef LISP_FEATURE_64_BIT
# ifdef LISP_FEATURE_BIG_ENDIAN
    printf("#define RUST_SYMBOL_PACKAGE_ID_OFFSET 4\n");
# elif defined LISP_FEATURE_X86_64
    printf("#define RUST_SYMBOL_PACKAGE_ID_OFFSET 1\n");
# else
    printf("#define RUST_SYMBOL_PACKAGE_ID_OFFSET 2\n");
# endif
#endif


    /* print.c: the names it prints for lowtags, widetags and slots, which
     * genesis writes as C arrays in genesis/tagnames.h. */
    EMIT_CONST_STRING_ARRAY(LOWTAG_NAMES, lowtag_names);
    EMIT_CONST_STRING_ARRAY(WIDETAG_NAMES, widetag_names);
    EMIT_STRING_ARRAY(SYMBOL_SLOTS, symbol_slots);
    EMIT_STRING_ARRAY(RATIO_SLOTS, ratio_slots);
    EMIT_STRING_ARRAY(COMPLEX_SLOTS, complex_slots);
    EMIT_STRING_ARRAY(CODE_SLOTS, code_slots);
    EMIT_STRING_ARRAY(SIMPLE_FUN_SLOTS, simple_fun_slots);
    EMIT_STRING_ARRAY(CLOSURE_SLOTS, closure_slots);
    EMIT_STRING_ARRAY(FUNCALLABLE_INSTANCE_SLOTS, funcallable_instance_slots);
    EMIT_STRING_ARRAY(WEAK_POINTER_SLOTS, weak_pointer_slots);
    EMIT_STRING_ARRAY(FDEFN_SLOTS, fdefn_slots);
    EMIT_STRING_ARRAY(VALUE_CELL_SLOTS, value_cell_slots);
    OFFSET(vector, length_);
    OFFSET(vector, data);

    /* runtime.c's core search: the size of the buffer it builds paths in. */
    printf("#define RUST_PATH_MAX %d\n", PATH_MAX);

    /* os-common.c's guard pages: madvise is preferred over mprotect, but
     * only if the headers know the advice, so whether they do is a build
     * fact.  0 means "not defined" - madvise never takes 0 as an advice. */
#ifdef MADV_GUARD_INSTALL
    printf("#define RUST_MADV_GUARD_INSTALL %d\n", MADV_GUARD_INSTALL);
    printf("#define RUST_MADV_GUARD_REMOVE %d\n", MADV_GUARD_REMOVE);
#else
    printf("#define RUST_MADV_GUARD_INSTALL 0\n");
    printf("#define RUST_MADV_GUARD_REMOVE 0\n");
#endif

    /* funcall.c, on builds whose control stack is not the C stack: the
     * arguments are pushed where this thread's control_stack_pointer
     * points. */
    OFFSET(thread, control_stack_pointer);

    /* runtime.c: the structs passed to and from the Rust option parser,
     * and the flag it sets. */
    OFFSET(cmdline_options, core);
    OFFSET(cmdline_options, argv);
    OFFSET(cmdline_options, disable_lossage_handler_p);
    OFFSET(cmdline_options, merge_core_pages);
    SIZEOF(cmdline_options);
    OFFSET(memsize_options, dynamic_space_size);
    OFFSET(memsize_options, thread_control_stack_size);
    OFFSET(memsize_options, thread_tls_bytes);
    OFFSET(memsize_options, present_in_core);
    SIZEOF(memsize_options);
    SIZEOF(lisp_startup_options);

    /* parse.c: the saved signal contexts hang off the thread's extra
     * data, at an address computed from dynamic_values_bytes. */
    OFFSET(extra_thread_data, sigcontexts);

    /* search.c: the package / symbol-table lookup, plus the brothertree
     * nodes and the split-ordered-list. */
    OFFSET(package, id);
    OFFSET(package, internal_symbols);
    OFFSET(package, external_symbols);
    OFFSET(symbol_table, _cells);
    printf("#define RUST_PACKAGE_LAYOUT_ID %d\n", PACKAGE_LAYOUT_ID);
    /* stringspace.c: the fd-stream layout, and two constants that only
     * the C headers know. */
    printf("#define RUST_FD_STREAM_BUFFER_LAYOUT_ID %d\n", FD_STREAM_BUFFER_LAYOUT_ID);
    printf("#define RUST_MOVABLE %d\n", MOVABLE);
    printf("#define RUST_OBJ_WRITTEN_FLAG %d\n", OBJ_WRITTEN_FLAG);
    OFFSET(layout, uw_id_word0);
    /* coalesce.c: the layout bitmap hangs off the end of a layout, whose
     * payload size comes from the header; symbol names and code sizes. */
    OFFSET(layout, sw_flags);
    SIZEOF(layout);
    OFFSET(symbol, name);
    /* stringspace.c visits a symbol's value, function and name. */
    OFFSET(symbol, value);
    OFFSET(symbol, info);
    OFFSET(code, boxed_size);
#ifdef LISP_FEATURE_SB_THREAD
    /* stop-the-world.c: the state byte, the semaphores and counters past
     * the thread struct, the TLS indices it reads and writes, and the
     * signal-set size sigcopyset copies.  (The semaphores exist only in a
     * GCSIGNAL build, which is the one that compiles this code.) */
    OFFSET(thread, pseudo_atomic_bits);
    OFFSET(thread, ffcall_active_p);
    OFFSET(thread_state_word, state);
    OFFSET(thread_state_word, control_stack_guard_page_protected);
    OFFSET(extra_thread_data, interrupt_data);
    OFFSET(interrupt_data, pending_mask);
    OFFSET(interrupt_data, gc_blocked_deferrables);
#if THREADS_USING_GCSIGNAL
    OFFSET(extra_thread_data, state_sem);
    OFFSET(extra_thread_data, state_not_running_sem);
    OFFSET(extra_thread_data, state_not_stopped_sem);
    OFFSET(extra_thread_data, state_not_running_waitcount);
    OFFSET(extra_thread_data, state_not_stopped_waitcount);
#endif
    printf("#define RUST_STATE_RUNNING %d\n", STATE_RUNNING);
    printf("#define RUST_STATE_STOPPED %d\n", STATE_STOPPED);
    /* RUST_STATE_DEAD is emitted with the crash-dump preamble above. */
    printf("#define RUST_TLS_GC_INHIBIT %d\n", GC_INHIBIT_tlsindex);
    printf("#define RUST_TLS_GC_PENDING %d\n", GC_PENDING_tlsindex);
    printf("#define RUST_TLS_STOP_FOR_GC_PENDING %d\n", STOP_FOR_GC_PENDING_tlsindex);
    printf("#define RUST_TLS_INTERRUPTS_ENABLED %d\n", INTERRUPTS_ENABLED_tlsindex);
    printf("#define RUST_TLS_ALLOW_WITH_INTERRUPTS %d\n", ALLOW_WITH_INTERRUPTS_tlsindex);
    printf("#define RUST_TLS_UNBLOCK_DEFERRABLES_ON_ENABLING_INTERRUPTS_P %d\n",
           UNBLOCK_DEFERRABLES_ON_ENABLING_INTERRUPTS_P_tlsindex);
    printf("#define RUST_TLS_INTERRUPT_PENDING %d\n", INTERRUPT_PENDING_tlsindex);
    printf("#define RUST_TLS_IN_WITHOUT_GCING %d\n", IN_WITHOUT_GCING_tlsindex);
    printf("#define RUST_TLS_UNWEAKENED_VECTORS %d\n", UNWEAKENED_VECTORS_tlsindex);
    printf("#define RUST_TLS_GC_PIN_CODE_PAGES %d\n", GC_PIN_CODE_PAGES_tlsindex);
    printf("#define RUST_TLS_CURRENT_UNWIND_PROTECT_BLOCK %d\n",
           CURRENT_UNWIND_PROTECT_BLOCK_tlsindex);
    printf("#define RUST_REAL_SIGSET_SIZE_BYTES %d\n", NSIG / 8);
    /* backtrace.c's describe_thread_state prints the pending handler. */
    OFFSET(interrupt_data, pending_handler);
    /* The full collector's weak-hash-table predicates use the packed
     * uw_flags field in hash-table.h. */
    printf("#define RUST_HASHTABLE_WEAKP_MASK %d\n", 8);
    printf("#define RUST_HASHTABLE_WEAKNESS_SHIFT %d\n", 6);
    printf("#define RUST_SINGLE_OBJECT_FLAG %d\n", SINGLE_OBJECT_FLAG);
    printf("#define RUST_OPEN_REGION_PAGE_FLAG %d\n", OPEN_REGION_PAGE_FLAG);
    printf("#define RUST_THREAD_PAGE_FLAG %d\n", THREAD_PAGE_FLAG);
    printf("#define RUST_FREE_PAGE_FLAG %d\n", FREE_PAGE_FLAG);
    printf("#define RUST_MAX_CONSES_PER_PAGE %d\n", MAX_CONSES_PER_PAGE);
    printf("#define RUST_GENCGC_PAGE_WORDS %d\n", GENCGC_PAGE_WORDS);
    printf("#define RUST_GENCGC_ALLOC_GRANULARITY %lu\n", (unsigned long)GENCGC_ALLOC_GRANULARITY);
    printf("#define RUST_SCRATCH_GENERATION %d\n", SCRATCH_GENERATION);
    OFFSET(interrupt_data, pending_signal);
    OFFSET(interrupt_data, pending_info);
    printf("#define RUST_NSIG %d\n", NSIG);
    printf("#define RUST_MAX_INTERRUPTS %d\n", MAX_INTERRUPTS);
    printf("#define RUST_TRAP_HALT %d\n", trap_Halt);
    printf("#define RUST_TRAP_PENDING_INTERRUPT %d\n", trap_PendingInterrupt);
    printf("#define RUST_TRAP_CERROR %d\n", trap_Cerror);
    printf("#define RUST_TRAP_BREAKPOINT %d\n", trap_Breakpoint);
    printf("#define RUST_TRAP_FUN_END_BREAKPOINT %d\n", trap_FunEndBreakpoint);
    printf("#define RUST_TRAP_SINGLE_STEP_AROUND %d\n", trap_SingleStepAround);
    printf("#define RUST_TRAP_SINGLE_STEP_BEFORE %d\n", trap_SingleStepBefore);
    printf("#define RUST_TRAP_INVALID_ARG_COUNT %d\n", trap_InvalidArgCount);
    printf("#define RUST_TRAP_MEMORY_FAULT_EMULATION %d\n", trap_MemoryFaultEmulation);
    printf("#define RUST_TRAP_UNINITIALIZED_LOAD %d\n", trap_UninitializedLoad);
    printf("#define RUST_TRAP_ERROR %d\n", trap_Error);
    /* arena.c: the arena's slots and the per-thread allocation hints. */
    OFFSET(arena, uw_current_block);
    OFFSET(arena, uw_first_block);
    OFFSET(arena, uw_huge_objects);
    OFFSET(arena, uw_original_size);
    OFFSET(arena, uw_growth_amount);
    OFFSET(arena, uw_huge_object_threshold);
    OFFSET(arena, uw_size_limit);
    OFFSET(arena, uw_length);
    OFFSET(arena, uw_bytes_wasted);
    OFFSET(arena, hidden);
    OFFSET(arena, link);
    OFFSET(arena, userdata);
    OFFSET(arena, uw_token);
    SIZEOF(arena);
    OFFSET(extra_thread_data, mixed_page_hint);
    OFFSET(extra_thread_data, cons_page_hint);
    OFFSET(hash_table, next_weak_hash_table);
    /* traceroot.c */
    OFFSET(closure, fun);
    OFFSET(sap, pointer);
    OFFSET(weak_pointer, value);
    printf("#define RUST_LFLIST_NODE_LAYOUT_ID %d\n", LFLIST_NODE_LAYOUT_ID);
    printf("#define RUST_PAGE_TYPE_UNBOXED %d\n", PAGE_TYPE_UNBOXED);
    printf("#define RUST_FINALIZER_STORE_VALUE_OFFSET %lu\n",
           (unsigned long)((lispobj)FINALIZER_STORE - LOWTAG_MASK - STATIC_SPACE_START
                           + offsetof(struct symbol, value)));
    printf("#define RUST_FINALIZER_REHASHLIST_VALUE_OFFSET %lu\n",
           (unsigned long)((lispobj)FINALIZER_REHASHLIST - LOWTAG_MASK - STATIC_SPACE_START
                           + offsetof(struct symbol, value)));
    printf("#define RUST_FINALIZERS_TRIGGERED_VALUE_OFFSET %lu\n",
           (unsigned long)((lispobj)FINALIZERS_TRIGGERED - LOWTAG_MASK - STATIC_SPACE_START
                           + offsetof(struct symbol, value)));
    printf("#define RUST_LINKAGE_NAME_MAP_VALUE_OFFSET %lu\n",
           (unsigned long)((lispobj)LINKAGE_NAME_MAP - LOWTAG_MASK - STATIC_SPACE_START
                           + offsetof(struct symbol, value)));
    printf("#define RUST_IMMOBILE_CODEBLOB_TREE_VALUE_OFFSET %lu\n",
           (unsigned long)((lispobj)IMMOBILE_CODEBLOB_TREE - LOWTAG_MASK - STATIC_SPACE_START
                           + offsetof(struct symbol, value)));
    printf("#define RUST_DYNSPACE_CODEBLOB_TREE_VALUE_OFFSET %lu\n",
           (unsigned long)((lispobj)DYNSPACE_CODEBLOB_TREE - LOWTAG_MASK - STATIC_SPACE_START
                           + offsetof(struct symbol, value)));
    printf("#define RUST_IMMOBILE_CODEBLOB_VECTOR_VALUE_OFFSET %lu\n",
           (unsigned long)((lispobj)IMMOBILE_CODEBLOB_VECTOR - LOWTAG_MASK - STATIC_SPACE_START
                           + offsetof(struct symbol, value)));
    printf("#define RUST_FREE_TLS_INDEX_VALUE_OFFSET %lu\n",
           (unsigned long)((lispobj)FREE_TLS_INDEX - LOWTAG_MASK - STATIC_SPACE_START
                           + offsetof(struct symbol, value)));
    printf("#define RUST_WEAK_VECTOR_VISITED_BIT %lu\n", (unsigned long)WEAK_VECTOR_VISITED_BIT);
    printf("#define RUST_HOPSCOTCH_HASH_FUN_DEFAULT %d\n", HOPSCOTCH_HASH_FUN_DEFAULT);
#endif

    /* save.c: the thread slots the saver clears, the sizes of the core
     * file's structures, the run-time options header, and the page table's
     * bitfield word. */
    OFFSET(thread, current_catch_block);
    OFFSET(thread, current_unwind_protect_block);
    printf("#define RUST_TLS_PINNED_OBJECTS %d\n", PINNED_OBJECTS_tlsindex);
    printf("#define RUST_SIZEOF_LISP_SIG_HANDLERS %lu\n",
           (unsigned long)sizeof lisp_sig_handlers);
    printf("#define RUST_SIZEOF_core_entry_elt %lu\n", (unsigned long)sizeof(core_entry_elt_t));
    printf("#define RUST_SIZEOF_corefile_pte %lu\n", (unsigned long)sizeof(struct corefile_pte));
    printf("#define RUST_RUNTIME_OPTIONS_MAGIC %lu\n", (unsigned long)RUNTIME_OPTIONS_MAGIC);
    printf("#define RUST_RUNTIME_OPTIONS_WORDS %d\n", RUNTIME_OPTIONS_WORDS);
#if defined LISP_FEATURE_GENCGC
    OFFSET(page, gen);
    OFFSET(generation, bytes_allocated);
    printf("#define RUST_NUM_GENERATIONS %d\n", NUM_GENERATIONS);
    printf("#define RUST_SIZEOF_GENERATION %lu\n", (unsigned long)sizeof(struct generation));
    {
        /* words_used_ is a bitfield, so its offset cannot be taken; hand
         * Rust the storage word and the mask this compiler produced rather
         * than restate the layout. */
        struct page probe;
        memset(&probe, 0, sizeof probe);
        probe.words_used_ = 0x7FFF;
        char *word_at = (char*)&probe + offsetof(struct page, type) - sizeof(page_words_t);
        printf("#define RUST_OFFSET_PAGE__WORDS_USED %lu\n",
               (unsigned long)(size_t)(word_at - (char*)&probe));
        printf("#define RUST_PAGE_WORDS_USED_MASK 0x%x\n",
               (unsigned)*(unsigned short*)word_at);
    }
#endif

#ifdef LISP_FEATURE_SB_THREAD
    /* thread.c: the thread and thread-instance slots it fills, the
     * per-thread alloc region it allocates from, and the extra data's
     * profiler semaphore. */
    OFFSET(thread, os_address);
    OFFSET(thread, sprof_enable);
    OFFSET(thread, sprof_data);
    OFFSET(thread, this);
    OFFSET(thread, profile_data);
    OFFSET(thread, tls_size);
    OFFSET(thread, alien_stack_pointer);
    OFFSET(thread, no_tls_value_marker);
    OFFSET(thread, stepping);
    OFFSET(thread, arena);
    OFFSET(extra_thread_data, sprof_lock);
    OFFSET(extra_thread_data, arena_savearea);
    OFFSET(thread_state_word, user_thread_p);
    OFFSET(thread_state_word, alien_stack_guard_page_protected);
    OFFSET(thread_state_word, binding_stack_guard_page_protected);
    OFFSET(thread_instance, ephemeral_p);
    OFFSET(thread_instance, uw_primitive_thread);
    OFFSET(thread_instance, os_tid);
    OFFSET(thread_instance, uw_os_thread);
    OFFSET(thread_instance, uw_control_stack_start);
    OFFSET(thread_instance, uw_control_stack_end);
    OFFSET(thread_instance, startup_info);
    OFFSET(thread_instance, _visible);
    OFFSET(thread_instance, interruptions);
    OFFSET(thread_instance, uw_max_stw_pause);
    OFFSET(thread_instance, uw_sum_stw_pause);
    OFFSET(thread_instance, uw_ct_stw_pauses);
    OFFSET(thread_instance, uw_gc_virtual_time);
    OFFSET(thread_instance, waiting_for);
    OFFSET(thread_instance, alloc_histogram);
#ifdef LISP_FEATURE_UNIX
    OFFSET(extra_thread_data, sprof_sem);
#endif
    SIZEOF(thread_instance);
    SIZEOF(extra_thread_data);
#endif

    /* coreparse.c: the object fields the loader's relocator reads and
     * writes, the page/generation slots it initializes, and the two
     * static symbols whose slots hold the TLS map and the linkage names. */
    OFFSET(symbol, hash);
    OFFSET(code, fixups);
    OFFSET(code, debug_info);
    printf("#define RUST_CODE_SLOTS_PER_SIMPLE_FUN %d\n", CODE_SLOTS_PER_SIMPLE_FUN);
    OFFSET(simple_fun, self);
    OFFSET(simple_fun, insts);
    OFFSET(page, scan_start_offset_);
    OFFSET(generation, gc_trigger);
    OFFSET(generation, num_gc);
    OFFSET(generation, cum_sum_bytes_allocated);
    OFFSET(generation, bytes_consed_between_gc);
    OFFSET(generation, number_of_gcs_before_promotion);
    OFFSET(generation, minimum_age_before_gc);
    printf("#define RUST_TLS_SYMBOL_MAP_OFFSET %lu\n",
           (unsigned long)((lispobj)TLS_SYMBOL_MAP - LOWTAG_MASK - STATIC_SPACE_START));
    printf("#define RUST_LINKAGE_NAME_MAP_OFFSET %lu\n",
           (unsigned long)((lispobj)LINKAGE_NAME_MAP - LOWTAG_MASK - STATIC_SPACE_START));

#if defined LISP_FEATURE_LINUX && defined LISP_FEATURE_X86_64
    /* x86-64-linux-os.c: the signal context's register file, FP area and
     * signal mask, the register numbers, and the fault address's place in
     * siginfo. */
    printf("#define RUST_OFFSET_UCONTEXT__GREG0 %lu\n",
           (unsigned long)offsetof(ucontext_t, uc_mcontext.gregs[0]));
    printf("#define RUST_OFFSET_UCONTEXT__FPREGS %lu\n",
           (unsigned long)offsetof(ucontext_t, uc_mcontext.fpregs));
    printf("#define RUST_OFFSET_UCONTEXT__UC_SIGMASK %lu\n",
           (unsigned long)offsetof(ucontext_t, uc_sigmask));
    printf("#define RUST_SIZEOF_GREG %lu\n", (unsigned long)sizeof(greg_t));
    printf("#define RUST_OFFSET_FPSTATE__CWD %lu\n",
           (unsigned long)offsetof(struct _fpstate, cwd));
    printf("#define RUST_OFFSET_FPSTATE__MXCSR %lu\n",
           (unsigned long)offsetof(struct _fpstate, mxcsr));
    printf("#define RUST_OFFSET_FPSTATE___XMM %lu\n",
           (unsigned long)offsetof(struct _fpstate, _xmm));
    printf("#define RUST_SIZEOF__XMMREG %lu\n", (unsigned long)sizeof(struct _xmmreg));
    printf("#define RUST_OFFSET_XSTATE__YMMH %lu\n",
           (unsigned long)offsetof(struct _xstate, ymmh));
    printf("#define RUST_OFFSET_SIGINFO__SI_ADDR %lu\n",
           (unsigned long)offsetof(siginfo_t, si_addr));
    printf("#define RUST_SIG_MEMORY_FAULT %d\n", SIG_MEMORY_FAULT);
#define EMIT_REG(name) printf("#define RUST_REG_" #name " %d\n", REG_##name)
    EMIT_REG(RAX); EMIT_REG(RCX); EMIT_REG(RDX); EMIT_REG(RBX);
    EMIT_REG(RSP); EMIT_REG(RBP); EMIT_REG(RSI); EMIT_REG(RDI);
    EMIT_REG(R8); EMIT_REG(R9); EMIT_REG(R10); EMIT_REG(R11);
    EMIT_REG(R12); EMIT_REG(R13); EMIT_REG(R14); EMIT_REG(R15);
    EMIT_REG(RIP); EMIT_REG(EFL);
#undef EMIT_REG
#endif
    /* breakpoint.c: the constant pool of a code object, and the linkage
     * cells of the two static symbols a trap calls. */
    OFFSET(code, constants);
    /* linux-mman.c: the space attributes and protections from os.h, and
     * the mmap flags a platform may not have (0 when it does not, so that
     * a flag test reads like the C's #ifdef). */
    printf("#define RUST_IS_GUARD_PAGE %d\n", IS_GUARD_PAGE);
    printf("#define RUST_ALLOCATE_LOW %d\n", ALLOCATE_LOW);
    printf("#define RUST_OS_VM_PROT_ALL %d\n", OS_VM_PROT_ALL);
    printf("#define RUST_OS_VM_PROT_NONE %d\n", OS_VM_PROT_NONE);
#ifdef MAP_STACK
    printf("#define RUST_MAP_STACK 0x%x\n", MAP_STACK);
#else
    printf("#define RUST_MAP_STACK 0\n");
#endif
#ifdef MAP_32BIT
    printf("#define RUST_MAP_32BIT 0x%x\n", MAP_32BIT);
#else
    printf("#define RUST_MAP_32BIT 0\n");
#endif
#ifdef MAP_FIXED_NOREPLACE
    printf("#define RUST_MAP_FIXED_NOREPLACE 0x%x\n", MAP_FIXED_NOREPLACE);
#else
    printf("#define RUST_MAP_FIXED_NOREPLACE 0\n");
#endif
    printf("#define RUST_HANDLE_BREAKPOINT_FNAME_INDEX %d\n",
           HANDLE_BREAKPOINT_fname_index);
    printf("#define RUST_HANDLE_SINGLE_STEP_TRAP_FNAME_INDEX %d\n",
           HANDLE_SINGLE_STEP_TRAP_fname_index);
    /* The two vitals-location ranges of static space, and the two
     * predicates coalesce.c uses to decide what an object is. */
    /* Cast to lispobj rather than subtracting pointers: integer
     * arithmetic folds "(static_start + C) - static_start" to C, which a
     * pointer difference does not (and which would leave the tool
     * needing the runtime's static_start at link time). */
    printf("#define RUST_NIL_SYMBOL_SLOTS_OFFSET %lu\n",
           (unsigned long)((lispobj)NIL_SYMBOL_SLOTS_START - (lispobj)STATIC_SPACE_START));
    printf("#define RUST_NIL_SYMBOL_SLOTS_END_OFFSET %lu\n",
           (unsigned long)((lispobj)NIL_SYMBOL_SLOTS_END - (lispobj)STATIC_SPACE_START));
#ifdef LISP_FEATURE_X86_64
    printf("#define RUST_T_SYMBOL_SLOTS_OFFSET %lu\n",
           (unsigned long)((lispobj)T_SYMBOL_SLOTS_START - (lispobj)STATIC_SPACE_START));
    printf("#define RUST_T_SYMBOL_SLOTS_END_OFFSET %lu\n",
           (unsigned long)((lispobj)T_SYMBOL_SLOTS_END - (lispobj)STATIC_SPACE_START));
#endif
    /* The FREE_TLS_INDEX symbol holds a thread's TLS length in its value slot;
     * the writer reads it, so the symbol's place in static space is emitted
     * the same way NIL's is - as an integer difference the compiler folds. */
    printf("#define RUST_FREE_TLS_INDEX_OFFSET %lu\n",
           (unsigned long)((lispobj)FREE_TLS_INDEX - (lispobj)LOWTAG_MASK
                           - (lispobj)STATIC_SPACE_START));
    /* Derive the packed widetag masks rather than copying their
     * literals, so that a change in gc-tables.h is picked up here.
     */
    {
        uword_t leaf = 0, specialized = 0, boxed_good = 0;
        int widetag;
        /* Real widetags are 1 mod 4.  The predicates use the shift count
         * widetag>>2 except for specialized_vector_widetag_p, which also
         * checks the low bound; testing the actual values keeps all three
         * masks indexed the same way. */
        for (widetag = 1; widetag < 256; widetag += 4) {
            if (leaf_obj_widetag_p(widetag)) leaf |= 1UL << (widetag >> 2);
            if (specialized_vector_widetag_p(widetag))
                specialized |= 1UL << (widetag >> 2);
            if (widetag_good_for_boxed_page_p(widetag))
                boxed_good |= 1UL << (widetag >> 2);
        }
        printf("#define RUST_LEAF_OBJ_WIDETAG_MASK 0x%lxLU\n", (unsigned long)leaf);
        printf("#define RUST_SPECIALIZED_VECTOR_WIDETAG_MASK 0x%lxLU\n",
               (unsigned long)specialized);
        printf("#define RUST_WIDETAG_GOOD_FOR_BOXED_PAGE_MASK 0x%lxLU\n",
               (unsigned long)boxed_good);
    }

    OFFSET(binary_node, uw_key);
    OFFSET(binary_node, _left);
    OFFSET(binary_node, _right);
    SIZEOF(binary_node);
    OFFSET(unary_node, child);
    OFFSET(solist_node, _node_next);
    OFFSET(solist_node, node_hash);
    OFFSET(solist_node, so_key);
    OFFSET(solist_node, so_data);
    OFFSET(split_ordered_list, head);
    OFFSET(split_ordered_list, uw_count);
    OFFSET(split_ordered_list, bins);
    /* LFLIST_TAIL_ATOM is static-space-relative, so emit the offset. */
    printf("#define RUST_LFLIST_TAIL_ATOM_OFFSET %lu\n",
           (unsigned long)(LFLIST_TAIL_ATOM - STATIC_SPACE_START));
    /* Layout ids live in genesis/instance.h, which build.rs does not
     * read.  (PACKAGE_LAYOUT_ID, above, is the negative one.) */
    printf("#define RUST_BROTHERTREE_UNARY_NODE_LAYOUT_ID %d\n",
           BROTHERTREE_UNARY_NODE_LAYOUT_ID);
    /* NIL rides along with them: static space start is chosen at load.*/
    printf("#define RUST_NIL_OFFSET %lu\n",
           (unsigned long)(NIL - STATIC_SPACE_START));

    /* alloc.c: the thread layout's stack sizes, the CSP page, and the
     * constants its allocation entry points test. */
    printf("#define RUST_LARGE_OBJECT_SIZE %lu\n", (unsigned long)LARGE_OBJECT_SIZE);
    printf("#define RUST_CONS_PAGE_USABLE_BYTES %lu\n",
           (unsigned long)(MAX_CONSES_PER_PAGE*CONS_SIZE*N_WORD_BYTES));
    printf("#define RUST_THREAD_CSP_PAGE_SIZE %lu\n",
           (unsigned long)THREAD_CSP_PAGE_SIZE);
    printf("#define RUST_HEAP_EXHAUSTED_ERROR_FNAME_INDEX %d\n",
           HEAP_EXHAUSTED_ERROR_fname_index);
    printf("#define RUST_PAGE_TYPE_BOXED %d\n", PAGE_TYPE_BOXED);
    printf("#define RUST_FUN_HEADER_NWORDS_MASK %d\n", FUN_HEADER_NWORDS_MASK);
    printf("#define RUST_OTHER_IMMEDIATE_0_LOWTAG %d\n", OTHER_IMMEDIATE_0_LOWTAG);
    printf("#define RUST_N_WORD_BITS %d\n", N_WORD_BYTES*8);
    printf("#define RUST_PAGE_TYPE_SMALL_MIXED %d\n", PAGE_TYPE_SMALL_MIXED);
    OFFSET(funcallable_instance, function);
    OFFSET(funcallable_instance, trampoline);
    OFFSET(funcallable_instance, instword1);
    OFFSET(array, data);
    OFFSET(array, displaced_p);
    OFFSET(array, displaced_from);
    SIZEOF(array);
    printf("#define RUST_WORD_SHIFT %d\n", WORD_SHIFT);
    printf("#define RUST_RUN_GC_HOOKS_VALUE_OFFSET %lu\n",
           (unsigned long)((lispobj)RUN_GC_HOOKS - LOWTAG_MASK - STATIC_SPACE_START
                           + offsetof(struct symbol, value)));
    printf("#define RUST_SUB_GC_FNAME_INDEX %d\n", SUB_GC_fname_index);
    printf("#define RUST_POST_GC_FNAME_INDEX %d\n", POST_GC_fname_index);
    printf("#define RUST_INTERNAL_ERROR_FNAME_INDEX %d\n", INTERNAL_ERROR_fname_index);
    printf("#define RUST_CONTROL_STACK_EXHAUSTED_ERROR_FNAME_INDEX %d\n",
           CONTROL_STACK_EXHAUSTED_ERROR_fname_index);
    printf("#define RUST_BINDING_STACK_EXHAUSTED_ERROR_FNAME_INDEX %d\n",
           BINDING_STACK_EXHAUSTED_ERROR_fname_index);
    printf("#define RUST_ALIEN_STACK_EXHAUSTED_ERROR_FNAME_INDEX %d\n",
           ALIEN_STACK_EXHAUSTED_ERROR_fname_index);
    printf("#define RUST_UNDEFINED_ALIEN_VARIABLE_ERROR_FNAME_INDEX %d\n",
           UNDEFINED_ALIEN_VARIABLE_ERROR_fname_index);
    printf("#define RUST_MEMORY_FAULT_ERROR_FNAME_INDEX %d\n",
           MEMORY_FAULT_ERROR_fname_index);
    printf("#define RUST_UNHANDLED_TRAP_ERROR_FNAME_INDEX %d\n",
           UNHANDLED_TRAP_ERROR_fname_index);

    /* parse.c also needs a few values that only the arch and symbol
     * headers know: the register count, and the tls index of
     * FREE_INTERRUPT_CONTEXT_INDEX. */
    printf("#define RUST_NREGS %d\n", NREGS);
    printf("#define RUST_FREE_INTERRUPT_CONTEXT_INDEX_TLSINDEX %lu\n",
           (unsigned long)FREE_INTERRUPT_CONTEXT_INDEX_tlsindex);
    return 0;
}
