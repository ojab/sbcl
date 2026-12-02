/*
 * C that only a Rust runtime needs.
 *
 * The files these came from are otherwise fully ported and no longer compiled
 * when USE_RUST_RUNTIME=yes, but three things cannot be written in stable
 * Rust: current_thread is `__thread` (or a Windows TLS slot, or a pthread
 * key), and an extern declaration of it from Rust fails to link with a TLS
 * reference mismatch; the ELF-embedded core's symbols are weak, which Rust
 * can only declare on unstable; and the build id is a generated string
 * literal included into an array initializer.  Everything else that used to
 * live beside them is in Rust.
 *
 * This file is not part of the C build: the originals still provide these
 * definitions there.
 */

#include <signal.h>
#include "genesis/sbcl.h"
#include "runtime.h"
#include "thread.h"

struct thread *sb_current_thread(void)
{
    return get_sb_vm_thread();
}

void sb_assign_current_thread(struct thread *thread)
{
    current_thread = thread;
}

/* The build id: coreparse.c includes the generated literal.  A Rust build's
 * core reader is handed the same array. */
unsigned char build_id[] =
#include "../../output/build-id.inc"
;

/* An executable with an ELF-embedded core defines these; a normal runtime
 * does not, and a weak declaration makes their addresses 0 there, which is
 * exactly what the C's checks test. */
extern __attribute__((weak)) lispobj
    lisp_code_start, lisp_jit_code, lisp_code_end, alien_linkage_values;

int sb_lisp_code_in_elf(void) { return &lisp_code_start != 0; }
lispobj *sb_alien_linkage_values(void) { return &alien_linkage_values; }
lispobj *sb_lisp_code_start(void) { return &lisp_code_start; }
lispobj *sb_lisp_jit_code(void) { return &lisp_jit_code; }
lispobj *sb_lisp_code_end(void) { return &lisp_code_end; }

/* alloc.c's stack sizes.  These are preprocessor constants (and SIGSTKSZ
 * may even be a sysconf call), so the Rust port asks this file rather than
 * restating them. */
unsigned long sb_binding_stack_size(void) { return BINDING_STACK_SIZE; }
unsigned long sb_alien_stack_size(void) { return ALIEN_STACK_SIZE; }
unsigned long sb_alt_stack_size(void)
{
#if defined LISP_FEATURE_WIN32
    return 0;
#elif defined LISP_FEATURE_ARM64 && defined LISP_FEATURE_DARWIN
    return SIGSTKSZ;
#else
    return 32 * SIGSTKSZ;
#endif
}

#ifdef LISP_FEATURE_GENCGC
#include "immobile-space.h"
#include "gc.h"
int sb_page_gen(int page) { return page_table[page].gen; }
int sb_pinned_p(lispobj obj, int page) { return pinned_p(obj, page); }
int sb_page_need_to_zero(int page) { return page_need_to_zero(page); }
void sb_set_page_need_to_zero(int page, int value) { set_page_need_to_zero(page, value); }
int sb_page_free_p(int page) { return page_free_p(page); }
int sb_page_type(int page) { return page_table[page].type; }
int sb_page_words_used(int page) { return page_table[page].words_used_; }
unsigned long sb_page_bytes_used(int page) { return page_bytes_used(page); }
void *sb_gc_cons_alloc(sword_t nbytes)
{
    return gc_general_alloc(cons_region, nbytes, PAGE_TYPE_CONS);
}
void *sb_alloc_region(int index) { return &gc_alloc_region[index]; }
lispobj sb_gc_copy_object_resizing(lispobj object, long nwords, void *region,
                                   int page_type, int old_nwords)
{
    return gc_copy_object_resizing(object, nwords, region, page_type, old_nwords);
}
void sb_os_flush_icache(void *start, size_t len) { os_flush_icache(start, len); }
lispobj sb_gc_copy_object(lispobj object, size_t nwords, void *region, int page_type)
{
    return gc_copy_object(object, nwords, region, page_type);
}
lispobj sb_copy_potential_large_object(lispobj object, sword_t nwords, void *region, int page_type)
{
    return copy_potential_large_object(object, nwords, region, page_type);
}
lispobj sb_copy_unboxed_object(lispobj object, sword_t nwords)
{
    return copy_unboxed_object(object, nwords);
}
void sb_notice_pointer_store(void *base, void *slot)
{
    notice_pointer_store(base, slot);
}
void sb_ensure_non_ptr_word_writable(void *addr)
{
    ensure_non_ptr_word_writable(addr);
}
void sb_ensure_cons_region_closed(void)
{
    ensure_region_closed(cons_region, PAGE_TYPE_CONS);
}
#endif

int finalizer_thread_runflag = 1;
#ifdef LISP_FEATURE_SB_THREAD
pthread_mutex_t finalizer_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t finalizer_condvar = PTHREAD_COND_INITIALIZER;
#endif

#if defined(LISP_FEATURE_SB_THREAD) && defined(LISP_FEATURE_GCC_TLS) \
    && !defined(LISP_FEATURE_WIN32)
/* globals.c's threaded residue.  The Rust crate owns every global in that
 * file, but three definitions cannot be expressed there: the compiler thread
 * local current_thread, and the genesis name tables and dyndebug struct whose
 * layout is the C compiler's. */
struct dyndebug_config dyndebug_config;
#include "genesis/tagnames.h"
__thread struct thread *current_thread;
#endif
