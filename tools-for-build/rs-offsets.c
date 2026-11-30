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


#include <limits.h> /* PATH_MAX */
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/mman.h> /* MADV_GUARD_INSTALL, where the kernel has it */

#include "genesis/sbcl.h"
#include "genesis/brothertree.h"
#include "code.h"
#include "genesis/closure.h"
#include "genesis/gc-tables.h"
#include "genesis/instance.h"
#include "genesis/package.h"
#include "genesis/split-ordered-list.h"
#include "genesis/thread.h"
#include "genesis/symbol.h"
#include "lispregs.h"
#include "os.h"
#include "thread.h"
#include "core.h"
#include "os.h"
#include "runtime.h"


#define OFFSET(type, field)                                             \
    printf("#define RUST_OFFSET_%s__%s %lu\n", #type, #field,            \
           (unsigned long)offsetof(struct type, field))
#define SIZEOF(type)                                                    \
    printf("#define RUST_SIZEOF_%s %lu\n", #type, (unsigned long)sizeof(struct type))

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
    OFFSET(thread, control_stack_start);
    OFFSET(thread, control_stack_end);
    OFFSET(thread, alien_stack_start); /* binding_stack_start is above */
    OFFSET(thread, next);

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
    /* Derive the packed widetag masks rather than copying their
     * literals, so that a change in gc-tables.h is picked up here.
     */
    {
        uword_t leaf = 0, specialized = 0;
        int widetag;
        for (widetag = 0; widetag < 256; widetag += 4) {
            if (leaf_obj_widetag_p(widetag)) leaf |= 1UL << (widetag >> 2);
            if (specialized_vector_widetag_p(widetag))
                specialized |= 1UL << (widetag >> 2);
        }
        printf("#define RUST_LEAF_OBJ_WIDETAG_MASK 0x%lxLU\n", (unsigned long)leaf);
        printf("#define RUST_SPECIALIZED_VECTOR_WIDETAG_MASK 0x%lxLU\n",
               (unsigned long)specialized);
    }

    OFFSET(binary_node, uw_key);
    OFFSET(binary_node, _left);
    OFFSET(binary_node, _right);
    SIZEOF(binary_node);
    OFFSET(unary_node, child);
    OFFSET(solist_node, _node_next);
    OFFSET(solist_node, node_hash);
    OFFSET(solist_node, so_key);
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

    /* parse.c also needs a few values that only the arch and symbol
     * headers know: the register count, and the tls index of
     * FREE_INTERRUPT_CONTEXT_INDEX. */
    printf("#define RUST_NREGS %d\n", NREGS);
    printf("#define RUST_FREE_INTERRUPT_CONTEXT_INDEX_TLSINDEX %lu\n",
           (unsigned long)FREE_INTERRUPT_CONTEXT_INDEX_tlsindex);
    return 0;
}
