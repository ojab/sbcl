/*
 * The three ELF constants that depend on the target machine, for the code
 * that writes an ELF core.  In a header of its own so that the offsets tool
 * (tools-for-build/rs-offsets.c) can report them to the Rust runtime without
 * restating the table.
 */

#ifndef _ELFCORE_ARCH_H_
#define _ELFCORE_ARCH_H_

#ifdef LISP_FEATURE_ARM64
# define ELF_MACHINE EM_AARCH64
# define CORE_ALIGNMENT 65536
# define OUR_RELOC_KIND R_AARCH64_ABS64
#elif defined LISP_FEATURE_PPC64 && defined LISP_FEATURE_LITTLE_ENDIAN /* assume abi v2 */
# define ELF_MACHINE EM_PPC64
# define CORE_ALIGNMENT 65536
# define OUR_RELOC_KIND R_PPC64_ADDR64
#elif defined LISP_FEATURE_X86_64
# define ELF_MACHINE EM_X86_64
# define CORE_ALIGNMENT 32768
# define OUR_RELOC_KIND R_X86_64_64
#endif

#endif /* _ELFCORE_ARCH_H_ */
