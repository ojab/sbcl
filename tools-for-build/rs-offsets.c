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

#include "genesis/sbcl.h"
#include "genesis/thread.h"
#include "genesis/symbol.h"
#include "lispregs.h"
#include "thread.h"

#include <stddef.h>
#include <stdio.h>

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

    /* parse.c: the saved signal contexts hang off the thread's extra
     * data, at an address computed from dynamic_values_bytes. */
    OFFSET(extra_thread_data, sigcontexts);

    /* parse.c also needs a few values that only the arch and symbol
     * headers know: the register count, and the tls index of
     * FREE_INTERRUPT_CONTEXT_INDEX. */
    printf("#define RUST_NREGS %d\n", NREGS);
    printf("#define RUST_FREE_INTERRUPT_CONTEXT_INDEX_TLSINDEX %lu\n",
           (unsigned long)FREE_INTERRUPT_CONTEXT_INDEX_tlsindex);
    return 0;
}
