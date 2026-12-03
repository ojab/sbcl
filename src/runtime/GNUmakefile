# -*- makefile -*- for the C-level run-time support for SBCL

# This software is part of the SBCL system. See the README file for
# more information.
#
# This software is derived from the CMUCL system, which was
# written at Carnegie Mellon University and released into the
# public domain. The software is in the public domain and is
# provided with absolutely no warranty. See the COPYING and CREDITS
# files for more information.

.PHONY: all clean TAGS tags targets

all: targets tags
TARGET=sbcl

# Allow using paxctl(8) or similar programs to adjust PaX permissions
# of src/runtime/sbcl during the build.
SBCL_PAXCTL ?= :

# Defaults which might be overridden or modified by values in the
# Config file. Most of them are same on most systems right now.
# If you need to override one of these, do it in Config.
LINKFLAGS += -g
DEPEND_FLAGS = -MM
GREP = grep
LD = ld

# By default, don't make and use a library, just use the object files.
LIBSBCL = $(OBJS)
USE_LIBSBCL = $(OBJS)
__LDFLAGS__ =

include ../../output/prefix.def

CFLAGS += -g -Wall -Wundef -Wsign-compare -Wpointer-arith -O3
ASFLAGS += $(CFLAGS)
CPPFLAGS += -I.

# Give make access to the target Lisp features.
include genesis/Makefile.features

# The Config file is the preferred place for tweaking options which
# are appropriate for particular setups (OS, ARCH, whatever). Make a
# Config-foo file for setup foo, then arrange for Config to be a
# symlink to Config-foo.
# Commonly used variables in Config are: ARCH_SRC, ASSEM_SRC, GC_SRC,
# OS_SRC, OS_LIBS
DISABLE_PIE=yes
include Config

# Disable PIE by default.
# We mostly do not care any more where the C code is located, and would
# prefer that C toolchain default be used, however, the limited address
# space in 32-bit architectures make it tricky to permit the .text segment
# to be placed arbitrarily if there is any risk of not being able to
# allocate the lisp readonly and static spaces on account of collision.
ifeq ($(DISABLE_PIE),yes)
ifneq ($(shell $(CC) -dumpspecs 2>/dev/null | grep -e '[^f]no-pie'),)
CFLAGS += -fno-pie
LINKFLAGS += -no-pie
LDFLAGS += -no-pie
__LDFLAGS__ += -no-pie
endif
ifneq ($(shell $(CC) -dumpspecs 2>/dev/null | grep -e '[^f]nopie'),)
CFLAGS += -fno-pie
LINKFLAGS += -nopie
LDFLAGS += -nopie
__LDFLAGS__ += -nopie
endif
endif

COMMON_SRC = alloc.c arena.c backtrace.c breakpoint.c coalesce.c	\
	coreparse.c dynbind.c funcall.c gc-common.c globals.c		\
	hopscotch.c hopscotch-objhash.c interr.c interrupt.c	\
	largefile.c main.c				\
	math.c monitor.c murmur_hash.c                    \
	os-common.c                                                     \
	print.c time.c                                                  \
	regnames.c runtime.c safepoint.c save.c                         \
	sc-offset.c search.c stringspace.c thread.c stop-the-world.c    \
	parse-tokens.c var-io-codec.c vars.c wrap.c

ifndef LISP_FEATURE_WIN32
COMMON_SRC += run-program.c sprof.c
endif

C_SRC = $(COMMON_SRC) ${ARCH_SRC} ${OS_SRC} ${GC_SRC}

# Optional Rust portions of the runtime (see rs/).  When
# USE_RUST_RUNTIME=yes (decided by make-config.sh and recorded in
# output/prefix.def), the C files ported to Rust are dropped here and
# replaced by the cargo-built static library, which provides the same
# C symbols.
# Rust build profile: release (default) or debug.  A debug build of the
# runtime is useful in its own right: it enables the debug_assert!s that
# check the C/Rust contracts at every FFI boundary.
RUST_PROFILE ?= release
ifeq ($(RUST_PROFILE),release)
  RUST_CARGO_FLAGS = --release
  RUST_PROFILE_DIR = release
else
  RUST_CARGO_FLAGS =
  RUST_PROFILE_DIR = debug
endif
RUST_LIB = rs/target/$(RUST_PROFILE_DIR)/libsbcl_rust_runtime.a
# The core references some runtime functions by name only (they are
# looked up when it loads), so nothing in the C objects would pull those
# archive members in.  Merge the whole archive into one relocatable
# object instead of relying on the linker to reach every member.
ifeq ($(shell uname -s),Darwin)
  RUST_WHOLE_ARCHIVE = -Wl,-all_load
  RUST_WHOLE_ARCHIVE_END =
else
  RUST_WHOLE_ARCHIVE = -Wl,--whole-archive
  RUST_WHOLE_ARCHIVE_END = -Wl,--no-whole-archive
endif
RUST_OBJ = rs/target/$(RUST_PROFILE_DIR)/sbcl_rust_runtime.o
# Struct offsets the Rust code needs, emitted by the C compiler (see
# tools-for-build/rs-offsets.c) and parsed by rs/build.rs.  Layouts of
# struct thread and friends come from Lisp defstructs via genesis, with
# C padding, so only the compiler can say what they are.
# Written to output/ rather than genesis/, which the bootstrap compares
# against the host build's copy of that directory.
RUST_OFFSETS_H = ../../output/rust-offsets.h
RUST_OFFSETS_TOOL = ../../tools-for-build/rs-offsets
RUST_PORTED_SRC = murmur_hash.c math.c hopscotch.c hopscotch-objhash.c \
	var-io-codec.c parse-tokens.c regnames.c search.c coalesce.c sc-offset.c \
	vars.c monitor.c print.c
ifndef LISP_FEATURE_DARWIN_JIT
# stringspace.c's Darwin/JIT variant is empty functions plus no
# test_dirty_all_gc_cards at all; the Rust module covers only the real one.
RUST_PORTED_SRC += stringspace.c
endif
ifdef LISP_FEATURE_SB_THREAD
# Only the threaded variant of dynbind.c is ported; the single-threaded
# build keeps the C file.
RUST_PORTED_SRC += dynbind.c
endif
ifndef LISP_FEATURE_WIN32
# Unix wrap.c is entirely in rs/src/wrap.rs; the C file's remaining
# implementations are win32-only (plus 32-bit/NetBSD time wrappers).
RUST_PORTED_SRC += wrap.c
endif
ifneq ($(or $(LISP_FEATURE_SB_THREAD),$(LISP_FEATURE_X86_64)),)
# funcall.c is ported for threaded and for x86-64 builds.  A build with
# neither keeps the C file for its callback trampoline, which needs the
# static symbol linkage machinery.
RUST_PORTED_SRC += funcall.c
endif
ifdef LISP_FEATURE_X86_64
ifndef LISP_FEATURE_WIN32
ifdef LISP_FEATURE_LINKAGE_SPACE
ifeq ($(LISP_FEATURE_TLS_BASED_MV_RETURN),)
# breakpoint.c is ported for the x86-64 build that finds the trapped pc's
# code object by looking it up, and whose traps do not have to save the
# thread's multiple-value buffer.  The reg_LRA architectures (ppc, mips),
# win32, builds without the linkage space and tls-based-mv-return builds
# keep the C file.
RUST_PORTED_SRC += breakpoint.c
endif
endif
endif
endif

ifdef LISP_FEATURE_LINUX
ifdef LISP_FEATURE_X86_64
# arena.c's Linux x86-64 GENCGC build with the tiny futex lock.
ifdef LISP_FEATURE_SB_THREAD
ifdef LISP_FEATURE_GENERATIONAL
ifdef LISP_FEATURE_IMMOBILE_SPACE
ifdef LISP_FEATURE_SB_FUTEX
ifndef LISP_FEATURE_SB_SAFEPOINT
ifndef LISP_FEATURE_MARK_REGION_GC
RUST_PORTED_SRC += arena.c
endif
endif
endif
endif
endif
endif
# traceroot.c's Linux x86-64 GENCGC build with the C stack as the control
# stack.
ifdef LISP_FEATURE_SB_THREAD
ifdef LISP_FEATURE_GENERATIONAL
ifdef LISP_FEATURE_IMMOBILE_SPACE
ifdef LISP_FEATURE_SOFT_CARD_MARKS
ifdef LISP_FEATURE_C_STACK_IS_CONTROL_STACK
ifndef LISP_FEATURE_SB_SAFEPOINT
ifndef LISP_FEATURE_MARK_REGION_GC
RUST_PORTED_SRC += traceroot.c
endif
endif
endif
endif
endif
endif
endif

# x86-64-arch.c's Linux x86-64 build.
ifdef LISP_FEATURE_SB_THREAD
ifdef LISP_FEATURE_LINKAGE_SPACE
ifdef LISP_FEATURE_IMMOBILE_SPACE
ifdef LISP_FEATURE_SOFT_CARD_MARKS
ifdef LISP_FEATURE_SB_FUTEX
ifndef LISP_FEATURE_SB_SAFEPOINT
ifndef LISP_FEATURE_UD2_BREAKPOINTS
ifndef LISP_FEATURE_INT4_BREAKPOINTS
RUST_PORTED_SRC += x86-64-arch.c
endif
endif
endif
endif
endif
endif
endif
endif

ifdef LISP_FEATURE_SB_THREAD
ifndef LISP_FEATURE_BACKTRACE_ON_SIGNAL
ifndef HAVE_LIBUNWIND
# backtrace.c's x86-64 frame-pointer walk.  The libunwind and
# backtrace-on-signal builds keep the C file.
RUST_PORTED_SRC += backtrace.c
endif
endif
ifdef LISP_FEATURE_GENERATIONAL
# sprof.c's x86-64 gencgc build: the sample store and SIGPROF handler.
RUST_PORTED_SRC += sprof.c
endif
endif

# alloc.c's threaded x86-64 gencgc build with system TLABs and the
# relocatable static space.
ifdef LISP_FEATURE_SB_THREAD
ifdef LISP_FEATURE_GENERATIONAL
ifdef LISP_FEATURE_LINKAGE_SPACE
ifdef LISP_FEATURE_IMMOBILE_SPACE
ifdef LISP_FEATURE_RELOCATABLE_STATIC_SPACE
ifdef LISP_FEATURE_SYSTEM_TLABS
ifdef LISP_FEATURE_C_STACK_IS_CONTROL_STACK
ifndef LISP_FEATURE_SB_SAFEPOINT
ifndef LISP_FEATURE_NONSTOP_FOREIGN_CALL
RUST_PORTED_SRC += alloc.c
endif
endif
endif
endif
endif
endif
endif
endif
endif

ifdef LISP_FEATURE_IMMOBILE_SPACE
# coreparse.c's ELF/gengc build; the loader reads siginfo-free structures but
# uses the x86-64 fixup formats and the ELF-embedded-core symbols.
RUST_PORTED_SRC += coreparse.c
ifdef LISP_FEATURE_SB_THREAD
ifndef LISP_FEATURE_SB_SAFEPOINT
ifndef LISP_FEATURE_ULTRAFUTEX
ifndef LISP_FEATURE_OS_THREAD_STACK
ifndef LISP_FEATURE_NONSTOP_FOREIGN_CALL
# thread.c's Linux x86-64 signal-driven build.  A safepoint build stops
# threads in safepoint.c; the ultrafutex, OS-thread-stack and
# nonstop-foreign-call builds keep the C file.
RUST_PORTED_SRC += thread.c
endif
endif
endif
endif
endif
endif

endif
endif

ifdef LISP_FEATURE_GENERATIONAL
ifndef LISP_FEATURE_WIN32
# save.c's gencgc build: it walks the page table and generation counters.
RUST_PORTED_SRC += save.c
endif
endif

ifdef LISP_FEATURE_SB_THREAD
ifndef LISP_FEATURE_SB_SAFEPOINT
# stop-the-world.c's signal-driven build; the safepoint build stops the
# world in safepoint.c, and a non-threaded build keeps the C stubs.
RUST_PORTED_SRC += stop-the-world.c
endif
endif

ifdef LISP_FEATURE_LINUX
ifdef LISP_FEATURE_X86_64
# The Linux OS layer is ported for x86-64: the futex and personality code
# is generic, but the memory-fault handler reads the fault address from
# siginfo, which is the Intel spelling; the other architectures call a
# function for it and keep the C files.
RUST_PORTED_SRC += linux-os.c x86-64-linux-os.c
endif
endif

ifdef LISP_FEATURE_LARGEFILE
ifeq ($(LISP_FEATURE_64_BIT),1)
# largefile.c's wrappers are one-line forwards when off_t is already 64
# bits; a 32-bit build, whose wrappers have to call lseek64 and friends,
# keeps the C file.
RUST_PORTED_SRC += largefile.c
endif
endif

ifdef LISP_FEATURE_USE_SYS_MMAP
# linux-mman.c maps the GC's spaces with the system call; a build that uses
# the C library's mmap keeps the C file.
RUST_PORTED_SRC += linux-mman.c
endif

ifndef LISP_FEATURE_WIN32
# runtime.c's startup driver calls into the C startup path it drives, and the
# win32 variant has its own.
RUST_PORTED_SRC += runtime.c
# time.c's win32 variant is not ported.
RUST_PORTED_SRC += time.c
# run-program.c is unix-only; win32 uses mswin functions instead.
RUST_PORTED_SRC += run-program.c
# os-common.c is fully ported; the two thread-local accessors that stable Rust
# cannot name live in rust-shims.c, which only a Rust build compiles.
RUST_PORTED_SRC += os-common.c
endif

# globals.c's threaded build: Rust owns the globals; current_thread is
# compiler TLS, and the genesis name tables and dyndebug struct keep their C
# layout, so those three live in rust-shims.c.
ifdef LISP_FEATURE_SB_THREAD
ifdef LISP_FEATURE_GCC_TLS
ifndef LISP_FEATURE_WIN32
RUST_PORTED_SRC += globals.c
endif
endif
endif

ifdef LISP_FEATURE_LINUX
ifdef LISP_FEATURE_X86_64
ifdef LISP_FEATURE_SB_THREAD
ifdef LISP_FEATURE_GENERATIONAL
ifdef LISP_FEATURE_IMMOBILE_SPACE
ifdef LISP_FEATURE_RELOCATABLE_STATIC_SPACE
ifndef LISP_FEATURE_SB_SAFEPOINT
ifndef LISP_FEATURE_MARK_REGION_GC
RUST_PORTED_SRC += immobile-space.c
RUST_PORTED_SRC += gc-common.c
RUST_PORTED_SRC += gencgc.c
GENCGC_SPLIT = yes
endif
endif
endif
endif
endif
endif
endif
endif

ifndef LISP_FEATURE_SB_SAFEPOINT
# safepoint.c is empty in a non-safepoint build; the safepoint implementation
# itself is not ported and keeps the C file.
RUST_PORTED_SRC += safepoint.c
endif

# fullcgc.c's Linux x86-64 GENCGC build with immobile space.  Mark-region
# and the configurations without the immobile spaces keep the C file.
ifdef LISP_FEATURE_LINUX
ifdef LISP_FEATURE_X86_64
ifdef LISP_FEATURE_SB_THREAD
ifdef LISP_FEATURE_GENERATIONAL
ifdef LISP_FEATURE_IMMOBILE_SPACE
ifdef LISP_FEATURE_RELOCATABLE_STATIC_SPACE
ifndef LISP_FEATURE_SB_SAFEPOINT
ifndef LISP_FEATURE_MARK_REGION_GC
RUST_PORTED_SRC += fullcgc.c
endif
endif
endif
endif
endif
endif
endif
endif

# interrupt.c's Linux x86-64 GCSIGNAL build: the other platforms and the
# safepoint variant keep the C file.
ifdef LISP_FEATURE_LINUX
ifdef LISP_FEATURE_X86_64
ifdef LISP_FEATURE_SB_THREAD
ifdef LISP_FEATURE_GENERATIONAL
ifdef LISP_FEATURE_IMMOBILE_SPACE
ifdef LISP_FEATURE_RELOCATABLE_STATIC_SPACE
ifdef LISP_FEATURE_C_STACK_IS_CONTROL_STACK
ifndef LISP_FEATURE_SB_SAFEPOINT
ifndef LISP_FEATURE_MARK_REGION_GC
RUST_PORTED_SRC += interrupt.c
endif
endif
endif
endif
endif
endif
endif
endif
endif

# C that only a Rust build needs: the few things Rust cannot express, whose C
# homes are otherwise ported and no longer compiled.  Not part of the C build,
# where the originals still define them.
RUST_ONLY_SRC = rust-shims.c

ifeq ($(USE_RUST_RUNTIME),yes)
C_SRC := $(filter-out $(RUST_PORTED_SRC),$(C_SRC))
ifndef LISP_FEATURE_WIN32
C_SRC += $(RUST_ONLY_SRC)
endif
ifdef GENCGC_SPLIT
C_SRC += gencgc-remainder.c
endif
RUST_OBJS = $(RUST_OBJ)
# wrap.c keeps its win32 half in C and compiles out the parts that
# Rust provides; the flag is not set on win32, where Rust's wrap
# module is compiled out instead.
ifndef LISP_FEATURE_WIN32
CPPFLAGS += -DSBCL_RUST_RUNTIME
endif
endif

SRCS = $(C_SRC) ${ASSEM_SRC} ldb.c

OBJS = $(C_SRC:.c=.o) $(ASSEM_SRC:.S=.o) ../../tlsf-bsd/tlsf/tlsf.o $(RUST_OBJS)

$(RUST_OFFSETS_TOOL): ../../tools-for-build/rs-offsets.c \
		$(filter-out $(RUST_OFFSETS_H),$(wildcard genesis/*.h))
	$(MAKE) -C ../../tools-for-build rs-offsets

$(RUST_OFFSETS_H): $(RUST_OFFSETS_TOOL)
	$(RUST_OFFSETS_TOOL) > $@.tmp && mv $@.tmp $@

$(RUST_LIB): $(wildcard rs/Cargo.toml rs/.cargo/config.toml rs/src/*.rs) \
		$(RUST_OFFSETS_H)
	cd rs && HAVE_LIBUNWIND="$(HAVE_LIBUNWIND)" cargo build $(RUST_CARGO_FLAGS)

$(RUST_OBJ): $(RUST_LIB)
	$(CC) -r -nostdlib $(RUST_WHOLE_ARCHIVE) $(RUST_LIB) \
	  $(RUST_WHOLE_ARCHIVE_END) -o $@

# ldb needs the library built with the ldb feature (it adds main()), which
# sbcl must not have in it at all: a second main() and the whole-archive link
# do not agree.  So it is a second build, into its own target directory, and
# only the ldb target uses it.
RUST_LDB_DIR = rs/target-ldb
RUST_LDB_LIB = $(RUST_LDB_DIR)/$(RUST_PROFILE_DIR)/libsbcl_rust_runtime.a
RUST_LDB_OBJ = $(RUST_LDB_DIR)/$(RUST_PROFILE_DIR)/sbcl_rust_runtime.o

$(RUST_LDB_LIB): $(wildcard rs/Cargo.toml rs/.cargo/config.toml rs/src/*.rs) \
		$(RUST_OFFSETS_H)
	cd rs && HAVE_LIBUNWIND="$(HAVE_LIBUNWIND)" cargo build $(RUST_CARGO_FLAGS) --features ldb \
		--target-dir $(patsubst rs/%,%,$(RUST_LDB_DIR))

$(RUST_LDB_OBJ): $(RUST_LDB_LIB)
	$(CC) -r -nostdlib $(RUST_WHOLE_ARCHIVE) $(RUST_LDB_LIB) \
	  $(RUST_WHOLE_ARCHIVE_END) -o $@

LIBS = ${OS_LIBS} $(LDLIBS) -lm

ifdef LISP_FEATURE_SB_SAFEPOINT
LDB_TARGET =
else
LDB_TARGET = ldb
endif

targets: $(TARGET) $(OBJTARGET) $(LDB_TARGET) sbcl.mk

# ldb is sbcl minus the pieces it provides for itself: main(), the crash-dump
# loader and the runtime functions a process that does not start Lisp has to
# stub out.  Those are rs/src/ldb.rs when the runtime is Rust and ldb.c when it
# is not; interr.c is compiled standalone either way, and everything else,
# monitor.c's commands included, is the same object file sbcl uses.
ifeq ($(USE_RUST_RUNTIME),yes)
LDB_OBJS = $(filter-out main.o interr.o runtime.o thread.o stop-the-world.o \
	safepoint.o,$(filter-out $(RUST_OBJ),$(OBJS)))
else
LDB_OBJS = $(filter-out main.o interr.o runtime.o thread.o stop-the-world.o \
	safepoint.o,$(OBJS))
endif
# ldb.o is not one of the shared objects, so it has no generated dependency
# file; this is the one header it shares with monitor.c.
ldb.o: ldb.c crash-dump.h
ldb: $(LIBSBCL) $(if $(filter yes,$(USE_RUST_RUNTIME)),$(RUST_LDB_OBJ))
ifeq ($(USE_RUST_RUNTIME),yes)
	$(CC) -g $(CPPFLAGS) $(CFLAGS) -DSTANDALONE_LDB -c -o standalone-interr.o interr.c
	$(CC) $(LINKFLAGS) -o ldb standalone-interr.o \
		$(RUST_LDB_OBJ) $(LDB_OBJS) $(LIBS)
else
	$(CC) -g $(CPPFLAGS) $(CFLAGS) -c -o ldb.o ldb.c
	$(CC) -g $(CPPFLAGS) $(CFLAGS) -DSTANDALONE_LDB -c -o standalone-interr.o interr.c
	$(CC) $(LINKFLAGS) -o ldb ldb.o standalone-interr.o \
		$(LDB_OBJS) $(LIBS)
endif

$(TARGET): $(LIBSBCL)
	$(CC) ${LINKFLAGS} -o $@ $(USE_LIBSBCL) $(LIBS)
	$(SBCL_PAXCTL) $@

# tests/heap-reloc/fake-mman.c supports linux and x86-64-darwin.
# This recipe may or may not work for other arch/os combinations
#
# The mock replaces os_alloc_gc_space.  A C runtime is an archive, so
# filtering linux-mman.o out keeps the mock the only definition; a Rust
# runtime is a single object, so the two have to be allowed to coexist and
# the first one in the link, the mock, wins.  The Darwin linker has no such
# option.
ifeq ($(USE_RUST_RUNTIME),yes)
ifdef LISP_FEATURE_ELF
HEAP_RELOC_LDFLAGS = -Wl,-z,muldefs
endif
endif
heap-reloc-test: ../../tests/heap-reloc/fake-mman.c $(OBJS)
	$(CC) ${LINKFLAGS} $(CPPFLAGS) -o $@ ../../tests/heap-reloc/fake-mman.c \
		$(filter-out darwin-mman.o linux-mman.o,$(OBJS)) $(LIBS) \
		$(HEAP_RELOC_LDFLAGS)

# Enable compiling gencgc with even more assertions and/or
# data collection, with COMPILING_TESTS. Not really used yet.
gc-unit-tests.o: CFLAGS=-g -DCOMPILING_TESTS
unit-tests: gc-unit-tests.o libsbcl.a
	$(CC) -g -no-pie -o $@ $^ -ldl -lpthread -lm

# ld -r -o sbcl.o works on Linux, but not on other platforms.
# On macOS, it fails to keep debug sections.
# On mingw64, it leads to an executable that cannot be executed.
sbcl.o: $(OBJS)
	$(LD) $(__LDFLAGS__) -r -o $@ $^

libsbcl.a: $(OBJS)
	rm -f $@ ; ar rcs $@ $(filter %.o,$^)

PIC_OBJS = $(subst .o,.pic.o,$(OBJS))
libsbcl.so: $(PIC_OBJS)
	$(CC) -shared -o $@ $^ $(LIBS) $(SOFLAGS)
# for this to work, you must have with-gcc-tls in your build features already.
# can't define it here because then it conflicts if you have it in both places.
%.pic.o: %.c
	$(CC) -fPIC -c $(CPPFLAGS) $(filter-out -fno-pie,$(CFLAGS)) $< -o $@
%.pic.o: %.S # (-fPIC doesn't affect hand-written assembly source)
	$(CC) -c $(CPPFLAGS) $(CFLAGS) $< -o $@ -DLIBSBCL

SHRINKWRAP_DEPS = ../../output/sbcl.core ../../tools-for-build/elftool.lisp
shrinkwrap-sbcl.s shrinkwrap-sbcl-core.o: $(SHRINKWRAP_DEPS)
	../../run-sbcl.sh --script ../../tools-for-build/elftool.lisp split \
	--dynamic-space-size 256 ../../output/sbcl.core shrinkwrap-sbcl.s
pie-shrinkwrap-sbcl.s pie-shrinkwrap-sbcl-core.o: $(SHRINKWRAP_DEPS)
	../../run-sbcl.sh --script ../../tools-for-build/elftool.lisp split --pie \
		../../output/sbcl.core pie-shrinkwrap-sbcl.s
# "Commas ... cannot appear in the text of an argument as written"
# There can not be any space after the comma on the next line,
# or else it becomes part of the expansion of $(comma)
comma := ,
shrinkwrap-sbcl: shrinkwrap-sbcl.s shrinkwrap-sbcl-core.o $(LIBSBCL)
	$(CC) -no-pie $(filter-out -Wl$(comma)--export-dynamic, $(LINKFLAGS)) \
 $(CFLAGS) -o $@ $^ $(filter-out -ldl, $(LIBS))
pie-shrinkwrap-sbcl: pie-shrinkwrap-sbcl.s pie-shrinkwrap-sbcl-core.o $(PIC_OBJS)
	$(CC) -pie -o $@ $^ $(LIBS)
semiwrap-sbcl: shrinkwrap-sbcl.s $(LIBSBCL)
	$(CC) $(LINKFLAGS) $(CFLAGS) -o $@ $^ $(LIBS)

# simpler version of core embedding where the core is just a section of the ELF file.
# tools-for-build/elftool could kinda do this but it didn't work as well as it
# does using the ELF writer from C, because firstly the interface is less
# polished and secondly it did not remove the need for -Wl,--export-dynamic.
# Note about $(LIBS) - we don't really need -ldl except os-common does reference it
# so removing it would break that. Also certain platforms need -lm and -lpthread
# to get in there so using the same link options as for the ordinary "sbcl"
# is just easiest.
embedcore-sbcl: $(LIBSBCL)
	../../run-sbcl.sh --no-sysinit --no-userinit \
	    --eval '(save-lisp-and-die "wrappedcore.o" :executable :elf-object)'
	$(CC) -no-pie $(filter-out -Wl$(comma)--export-dynamic, $(LINKFLAGS)) \
 $(CFLAGS) -o $@ wrappedcore.o $^ $(LIBS)

sbcl.mk: Config
	( echo 'CC=$(CC)' ; \
	  echo 'LD=$(LD)' ; \
	  echo 'CFLAGS=$(CFLAGS)' ; \
	  echo 'ASFLAGS=$(ASFLAGS)' ; \
	  echo 'LINKFLAGS=$(LINKFLAGS)' ; \
	  echo 'LDFLAGS=$(LDFLAGS)' ; \
	  echo '__LDFLAGS__=$(__LDFLAGS__)' ; \
	  echo 'LIBS=$(LIBS)' ; \
	  if [ -n '$(LISP_FEATURE_SB_LINKABLE_RUNTIME)' ] ; then \
	    echo 'LIBSBCL=$(LIBSBCL)' ; \
	    echo 'USE_LIBSBCL=$(USE_LIBSBCL)' ; \
	  fi ; \
	  : ) > $@

# || true because we don't want the build to break if etags isn't there.
# ...but it's still nice to have it done by default.
HEADERS=$(wildcard *.h genesis/*.h)
INC=$(wildcard *.inc)
TAGS tags: $(SRCS) $(HEADERS) $(INC)
	@etags --language=c $(SRCS) $(HEADERS) $(INC) || true

clean:
	-rm -f *.[do] ../../tlsf-bsd/tlsf/tlsf.o $(TARGET) *.tmp libsbcl.a \
 ldb unit-tests libsbcl.a shrinkwrap-sbcl* sbcl.mk core
	-rm -rf rs/target ../../output/rust-offsets.h

%.d: %.c
	@$(CC) $(DEPEND_FLAGS) $(CPPFLAGS) $< > $@.tmp; \
	sed 's,\($*\)\.o[ :]*,\1.o $@ : ,g' < $@.tmp > $@; \
	rm -f $@.tmp

%.d: %.S
	@$(CC) $(DEPEND_FLAGS) $(CPPFLAGS) $< > $@.tmp; \
	sed 's,\($*\)\.o[ :]*,\1.o $@ : ,g' < $@.tmp > $@; \
	rm -f $@.tmp

# By including those files, we cause GNU make to automatically re-make
# all dependencies of the .c file if necessary.
ifneq ($(MAKECMDGOALS),clean)
-include $(C_SRC:.c=.d) $(ASSEM_SRC:.S=.d)
endif
