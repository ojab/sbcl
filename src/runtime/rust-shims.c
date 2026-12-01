/*
 * C that only a Rust runtime needs.
 *
 * The files these came from are otherwise fully ported and no longer compiled
 * when USE_RUST_RUNTIME=yes, but these two reach a compiler- and
 * target-specific thread-local that stable Rust cannot name at all:
 * current_thread is `__thread` (or a Windows TLS slot, or a pthread key), and
 * an extern declaration of it from Rust fails to link with a TLS reference
 * mismatch.  Everything else that used to live beside them is in Rust.
 *
 * This file is not part of the C build: the originals still provide these
 * functions there.
 */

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
