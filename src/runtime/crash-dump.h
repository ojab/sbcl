/* The crash dump's header: the preamble that save_gc_crashdump writes and
 * load_gc_crashdump reads, and the marker that says the two agree.
 *
 * The writer is in monitor.c (both sbcl and ldb can be told to save), the
 * loader is in ldb.c (only ldb loads), so the layout they share is here.
 * Include this after genesis/sbcl.h, which is where the types come from.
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

#ifndef CRASH_DUMP_H
#define CRASH_DUMP_H

struct crash_preamble {
    uword_t signature;
    uword_t linkage_start;
    uword_t linkage_nbytes;
    uword_t static_start;
    uword_t static_nbytes;
    uword_t static_freeptr;
    uword_t readonly_start;
    uword_t readonly_nbytes;
    uword_t permgen_start;
    uword_t permgen_nbytes;
    uword_t dynspace_start;
    long dynspace_npages_total;
    long dynspace_npages_used;
    int card_size;
    int card_table_nbits;
    // fixedobj data dumped: pages, page table
    uword_t fixedobj_start, fixedobj_size, fixedobj_free_pointer;
    // text data dumped: pages, touched_bits, page table
    uword_t text_start, text_size;
    lispobj *tlsf_mem_start, *text_space_highwatermark;
    lispobj sentinel_block[3];
    void* tlsf_control_address;
    int nthreads;
    int tls_size;
    lispobj lisp_package_vector;
    int sizeof_context;
    int tlsf_control_size;
    char sprof_enabled;
    char pin_dynspace_code;
};
struct crash_thread_preamble {
    uword_t address;
    uword_t has_context;
    uword_t control_stack_nbytes;
    uword_t binding_stack_nbytes;
};

// Prevent some mixups in case you add fields to the crash dump
extern const uword_t CRASH_PREAMBLE_SIGNATURE;

/* show a section's bytes on stderr as they go past, for debugging a dump */
void maybe_show_contents(char *legend, void *buf, long nbytes);
#endif /* CRASH_DUMP_H */
