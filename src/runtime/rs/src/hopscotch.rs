//! Port of hopscotch.c: our implementation of the hopscotch hashing
//! algorithm described in
//! http://people.csail.mit.edu/shanir/publications/disc2008_submission_98.pdf
//! which is an extremely simple variation on linear probing that
//! provides a guaranteed bound on the number of probes.
//!
//! The Lisp-object-aware hash/compare hooks (vector_eql,
//! vector_sxhash, sxhash_simple_string_key) remain in C
//! (hopscotch-objhash.c) and are called through the same function
//! pointers as before.  The struct layout must match struct
//! hopscotch_table in hopscotch.h exactly: C code reads and writes
//! its fields directly.

use core::ffi::{c_char, c_void};
use core::ptr::{null_mut, write_bytes};

use crate::genesis::{GENCGC_CARD_SHIFT, N_LOWTAG_BITS};
use crate::hopscotch_objhash::{sxhash_simple_string_key, vector_eql, vector_sxhash};
use crate::support::{WORD_SHIFT, gc_assert};

unsafe extern "C" {
    fn os_allocate(len: usize) -> *mut u8;
    fn os_deallocate(addr: *mut u8, len: usize);
    #[cfg(not(lisp_feature_sb_safepoint))]
    static os_reported_page_size: i32;
    // libc, for the safepoint variant of the allocator
    #[cfg(lisp_feature_sb_safepoint)]
    fn calloc(nmemb: usize, size: usize) -> *mut u8;
    #[cfg(lisp_feature_sb_safepoint)]
    fn free(ptr: *mut u8);
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SeekStats {
    n_seeks: i32,
    n_probes: i32,
}

/// Must match `struct hopscotch_table` in hopscotch.h.
#[repr(C)]
#[derive(Default)]
pub struct HopscotchTable {
    /// coalesce.c reads the key at an index it got from hopscotch_get.
    pub(crate) keys: *mut usize,    // uword_t*
    hops: *mut u32,      // unsigned*
    pub(crate) values: *mut isize,  // sword_t*
    get_value: Option<unsafe extern "C" fn(*mut HopscotchTable, i32) -> isize>,
    hash: Option<unsafe extern "C" fn(usize) -> u32>,
    compare: Option<unsafe extern "C" fn(usize, usize) -> i32>,
    pub(crate) mask: u32,
    pub(crate) hop_range: i32,
    pub(crate) count: i32,
    threshold: i32,  // max count before sizing up
    prev_size: i32,  // in cells, as specified to hopscotch_create()
    mem_size: usize, // in bytes, for zero-filling when done using
    hit: SeekStats,
    miss: SeekStats,
    value_size: c_char, // number of bytes in a value: 0,1,2,4,8
    hashfun: c_char,    // 1 or 2 to pick fast or slow
    resized: c_char,    // set to 1 if sized up since last reset
    rehashing: c_char,  // set to 1 during rehash
}

impl HopscotchTable {
    pub(crate) const ZERO: Self = Self {
        keys: core::ptr::null_mut(),
        hops: core::ptr::null_mut(),
        values: core::ptr::null_mut(),
        get_value: None,
        hash: None,
        compare: None,
        mask: 0,
        hop_range: 0,
        count: 0,
        threshold: 0,
        prev_size: 0,
        mem_size: 0,
        hit: SeekStats { n_seeks: 0, n_probes: 0 },
        miss: SeekStats { n_seeks: 0, n_probes: 0 },
        value_size: 0,
        hashfun: 0,
        resized: 0,
        rehashing: 0,
    };
}

pub(crate) const HOPSCOTCH_HASH_FUN_DEFAULT: i32 = 1;
pub(crate) const HOPSCOTCH_HASH_FUN_MIX: i32 = 2;
const HOPSCOTCH_STRING_HASH: i32 = 3;
pub(crate) const HOPSCOTCH_VECTOR_HASH: i32 = 4;

// ------------------------------------------------------------------
// Allocation.  With sb-safepoint, plain calloc/free are safe to use;
// otherwise a tiny cache of blocks is kept, because the stop-for-GC
// signal might arrive while another thread holds the malloc lock.

#[cfg(lisp_feature_sb_safepoint)]
/// # Safety
///
/// The result must be freed with hopscotch_deallocate, and the caller must
/// not exceed NBYTES.
unsafe fn hopscotch_allocate(nbytes: usize) -> *mut u8 {
    // SAFETY: forwarding to libc.
    unsafe { calloc(1, nbytes) }
}

#[cfg(lisp_feature_sb_safepoint)]
/// # Safety
///
/// As for hopscotch_allocate.
unsafe fn cached_allocate(nbytes: usize) -> *mut u8 {
    // SAFETY: as above.
    unsafe { calloc(1, nbytes) }
}

#[cfg(lisp_feature_sb_safepoint)]
/// # Safety
///
/// PTR must have come from the allocator that handed it out.
unsafe fn cached_deallocate(mem: *mut u8, _zero_fill_length: usize) {
    // SAFETY: mem came from calloc.
    unsafe { free(mem as *mut c_void) }
}

#[cfg(not(lisp_feature_sb_safepoint))]
const N_CACHED_ALLOCS: usize = 2;
/// Hopscotch storage allocation granularity: our usual value of
/// "page size" is the GC page size, which is coarser than necessary.
#[cfg(not(lisp_feature_sb_safepoint))]
const HH_ALLOCATION_GRANULARITY: usize = 4096;
#[cfg(not(lisp_feature_sb_safepoint))]
const ALLOCATION_OVERHEAD: usize = 2 * core::mem::size_of::<u32>();

#[cfg(not(lisp_feature_sb_safepoint))]
static mut CACHED_ALLOC: [*mut u8; N_CACHED_ALLOCS] = [null_mut(); N_CACHED_ALLOCS];

/// Return the number of usable bytes (excluding the header) in an
/// allocation: a 32-bit length stored just before the block.
#[cfg(not(lisp_feature_sb_safepoint))]
/// # Safety
///
/// X must be a block from the allocator.
unsafe fn usable_size(x: *mut u8) -> usize {
    // SAFETY: x is a block from cached_allocate/os_allocate with the
    // header written below.
    unsafe { *((x as *mut u32).sub(1)) as usize }
}

/// # Safety
///
/// As for hopscotch_allocate.
#[cfg(not(lisp_feature_sb_safepoint))]
unsafe fn cached_allocate(mut nbytes: usize) -> *mut u8 {
    // SAFETY: all pointers manipulated here originate from
    // os_allocate and carry a valid size header.
    unsafe {
        // See if either cached allocation is large enough.
        let cache = &mut *core::ptr::addr_of_mut!(CACHED_ALLOC);
        for slot in cache.iter_mut() {
            if !slot.is_null() && usable_size(*slot) >= nbytes {
                let result = *slot;
                *slot = null_mut(); // remove from the pool
                return result;
            }
        }
        // Request more memory, not using malloc().  Round up, since
        // the OS will give more than asked if the request is not a
        // multiple of the mmap granularity, which we'll assume is 4K.
        // (It doesn't actually matter.)
        nbytes = (nbytes + HH_ALLOCATION_GRANULARITY - 1) & !(HH_ALLOCATION_GRANULARITY - 1);
        let mem = os_allocate(nbytes);
        gc_assert(!mem.is_null(), b"hopscotch: os_allocate failed\0");
        let result = mem.add(ALLOCATION_OVERHEAD);
        *((result as *mut u32).sub(1)) = (nbytes - ALLOCATION_OVERHEAD) as u32;
        result
    }
}

/// Return 'mem' to the cache, first zero-filling to the specified
/// length; or release it to the OS if the cache is full of larger
/// blocks.
#[cfg(not(lisp_feature_sb_safepoint))]
/// # Safety
///
/// PTR must have come from the allocator that handed it out.
unsafe fn cached_deallocate(mem: *mut u8, zero_fill_length: usize) {
    // SAFETY: as in cached_allocate.
    unsafe {
        let cache = &mut *core::ptr::addr_of_mut!(CACHED_ALLOC);
        let mut line = 0;
        if !cache[0].is_null() {
            if cache[1].is_null() {
                line = 1;
            } else {
                // Try to retain whichever 2 blocks are largest (the
                // given one and cached ones) in the hope of
                // fulfilling future requests from cache.
                let this_size = usable_size(mem);
                let cached_size0 = usable_size(cache[0]);
                let cached_size1 = usable_size(cache[1]);
                if !(this_size > cached_size0 || this_size > cached_size1) {
                    // mem is not strictly larger than either cached
                    // block.  Release it.
                    os_deallocate(
                        mem.sub(ALLOCATION_OVERHEAD),
                        usable_size(mem) + ALLOCATION_OVERHEAD,
                    );
                    return;
                }
                // Evict and replace the smaller of the two entries.
                if cached_size1 < cached_size0 {
                    line = 1;
                }
                os_deallocate(
                    cache[line].sub(ALLOCATION_OVERHEAD),
                    usable_size(cache[line]) + ALLOCATION_OVERHEAD,
                );
            }
        }
        write_bytes(mem, 0, zero_fill_length);
        cache[line] = mem;
    }
}

/// Called once on runtime startup, from gc_init().
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hopscotch_init() {
    #[cfg(not(lisp_feature_sb_safepoint))]
    // SAFETY: startup, single-threaded.
    unsafe {
        // Prefill the cache with 2 entries, each the size of a
        // kernel page.
        let n_bytes_per_slice = os_reported_page_size as usize;
        let mem = os_allocate(N_CACHED_ALLOCS * n_bytes_per_slice);
        gc_assert(!mem.is_null(), b"hopscotch: os_allocate failed\0");
        let cache = &mut *core::ptr::addr_of_mut!(CACHED_ALLOC);
        cache[0] = mem.add(ALLOCATION_OVERHEAD);
        cache[1] = cache[0].add(n_bytes_per_slice);
        // Write the user-visible size of each allocation into the
        // block header.
        for slot in cache.iter() {
            *((*slot as *mut u32).sub(1)) =
                (n_bytes_per_slice - ALLOCATION_OVERHEAD) as u32;
        }
    }
}

// ------------------------------------------------------------------
// Table accessors.  The key/value/hop arrays live in one block of
// C-allocated storage; all raw-pointer arithmetic is confined to
// these methods.

impl HopscotchTable {
    pub(crate) fn max_key_index(&self) -> i32 {
        // Largest physical index in which you can probe without
        // overrunning the key array: logical bins plus the overlap.
        self.mask as i32 + self.hop_range - 1
    }
    #[inline]
    fn check_key_index(&self, i: i32) {
        debug_assert!(i >= 0 && i <= self.max_key_index(), "key index {i} out of range");
    }
    #[inline]
    fn check_hop_index(&self, i: i32) {
        debug_assert!(i >= 0 && i <= self.mask as i32, "hop index {i} out of range");
    }
    fn key(&self, i: i32) -> usize {
        self.check_key_index(i);
        // SAFETY: callers only use indices in [0, max_key_index].
        unsafe { *self.keys.add(i as usize) }
    }
    fn set_key(&mut self, i: i32, k: usize) {
        self.check_key_index(i);
        // SAFETY: as above.
        unsafe { *self.keys.add(i as usize) = k }
    }
    fn hop(&self, i: i32) -> u32 {
        self.check_hop_index(i);
        // SAFETY: callers only use logical indices in [0, mask].
        unsafe { *self.hops.add(i as usize) }
    }
    fn set_hop(&mut self, i: i32, v: u32) {
        self.check_hop_index(i);
        // SAFETY: as above.
        unsafe { *self.hops.add(i as usize) = v }
    }
    fn set_hop_bit(&mut self, i: i32, bit: i32) {
        self.set_hop(i, self.hop(i) | (1u32 << bit));
    }
    /// Value at INDEX, honoring the element size.  For a hashset
    /// (value_size 0), returns the found index + 1 so that 0 can
    /// mean "not found".
    fn val(&self, index: i32) -> isize {
        self.check_key_index(index);
        let i = index as usize;
        // SAFETY: as above; the values area is aligned for any of
        // these element sizes (see hopscotch_realloc).
        unsafe {
            match self.value_size as i32 {
                #[cfg(target_pointer_width = "64")]
                8 => *self.values.add(i),
                4 => *(self.values as *const i32).add(i) as isize,
                2 => *(self.values as *const i16).add(i) as isize,
                1 => *(self.values as *const i8).add(i) as isize,
                _ => index as isize + 1,
            }
        }
    }
    fn set_val(&mut self, index: i32, val: isize) {
        self.check_key_index(index);
        let i = index as usize;
        // SAFETY: as in val().
        unsafe {
            match self.value_size as i32 {
                #[cfg(target_pointer_width = "64")]
                8 => *self.values.add(i) = val,
                4 => *(self.values as *mut i32).add(i) = val as i32,
                2 => *(self.values as *mut i16).add(i) = val as i16,
                1 => *(self.values as *mut i8).add(i) = val as i8,
                _ => (),
            }
        }
    }
    fn put_pair(&mut self, i: i32, k: usize, v: isize) {
        self.set_key(i, k);
        if !self.values.is_null() {
            self.set_val(i, v);
        }
    }
}

// The value-getter hooks stored in the struct.  Each table has one of
// these installed according to its value size, and C calls it through
// the function pointer; they all defer to the table's own accessor,
// which applies the bounds check and the element-size switch.
macro_rules! value_getter {
    ($name:ident) => {
        unsafe extern "C" fn $name(ht: *mut HopscotchTable, index: i32) -> isize {
            match unsafe { ht.as_ref() } { // SAFETY: per the enclosing function's contract.
                Some(ht) => ht.val(index),
                None => crate::support::lose(b"hopscotch: null table in value getter\0"),
            }
        }
    };
}

value_getter!(get_val1);
value_getter!(get_val2);
value_getter!(get_val4);
#[cfg(target_pointer_width = "64")]
value_getter!(get_val8);

// ------------------------------------------------------------------
// Hashing.

/// The right shift by N_LOWTAG_BITS is specific to SBCL; the mixing
/// itself is exactly the MurmurHash3 fmix32 finalizer.  Internal:
/// only used as the "mix" hash hook, and it needs the uword_t
/// signature that murmur3_fmix32 lacks.
pub(crate) extern "C" fn hmix(key: usize) -> u32 {
    crate::murmur_hash::murmur3_fmix32((key >> N_LOWTAG_BITS) as u32)
}

/// By default, XOR values based on the page number and the relative
/// index into the page, disregarding lowtag bits.  If a specific
/// function has been set, then use that.
fn hash(ht: &HopscotchTable, x: usize) -> u32 {
    if let Some(f) = ht.hash {
        // SAFETY: the stored functions accept any uword.
        return unsafe { f(x) };
    }
    #[cfg(lisp_feature_generational)]
    {
        ((x >> GENCGC_CARD_SHIFT) ^ (x >> (1 + WORD_SHIFT))) as u32
    }
    #[cfg(not(lisp_feature_generational))]
    {
        (x >> (1 + WORD_SHIFT)) as u32
    }
}

// ------------------------------------------------------------------
// Creation, resizing, destruction.

/// Initialize 'ht' for 'size' logical bins with a max hop of
/// 'hop_range'.  'valuesp' makes a hash-map if true; a hash-set if
/// false.  Hop range will be selected automatically if 0.
fn realloc_table(ht: &mut HopscotchTable, size: i32, hop_range: i32) {
    // Somewhat arbitrary criteria that improve the worst-case probes
    // for small hashtables.  The reference algorithm uses a fixed
    // max hop of 32, but fewer is better, and our pinned object
    // table tends to be very small.
    let hop_range = if hop_range != 0 {
        hop_range
    } else if size <= 1023 {
        8
    } else if size <= 16384 {
        16
    } else {
        32
    };

    // The key/value arrays are *not* circular.  The last few logical
    // cells in the key array can use physical cells at indices
    // greater than 'size'; there's no wrapping back to index 0.
    let n_keys = size + (hop_range - 1);
    let storage_size = (core::mem::size_of::<usize>() + ht.value_size as usize)
        * (n_keys as usize)
        + core::mem::size_of::<u32>() * (size as usize); // hop bitmasks

    if !ht.keys.is_null() {
        #[cfg(not(lisp_feature_sb_safepoint))]
        // SAFETY: ht.keys is a live block from cached_allocate.
        unsafe {
            gc_assert(
                usable_size(ht.keys as *mut u8) >= storage_size,
                b"hopscotch: block too small on realloc\0",
            );
        }
    } else {
        // SAFETY: fresh allocation.
        ht.keys = unsafe { cached_allocate(storage_size) } as *mut usize;
    }

    ht.mem_size = storage_size;
    ht.mask = (size - 1) as u32;
    ht.hop_range = hop_range;
    ht.threshold = n_keys * 13 / 16; // target load ~= 81.25%
    // SAFETY: the block holds n_keys keys, then 'size' hops, then
    // 'size' values of value_size bytes each.
    unsafe {
        ht.hops = ht.keys.add(n_keys as usize) as *mut u32;
        // Values will be properly aligned no matter what, because
        // the largest alignment we'd need is 8 bytes, which is twice
        // the alignment of a hop entry, and 'size' is an even number.
        ht.values = if ht.value_size != 0 {
            ht.hops.add(size as usize) as *mut isize
        } else {
            null_mut()
        };
    }
}

/// Initialize 'ht' for first use, which entails zeroing the counters
/// and allocating storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hopscotch_create(
    ht: *mut HopscotchTable,
    hashfun: i32,
    bytes_per_value: i32,
    size: i32,
    hop_range: c_char,
) {
    debug_assert!(!ht.is_null(), "ht must be non-null");
    debug_assert!(size > 0, "size must be positive");
    debug_assert!(hop_range >= 0, "hop_range must not be negative");
    // SAFETY: the caller provides a writable struct hopscotch_table.
    let ht = unsafe { &mut *ht };
    gc_assert(
        (size & (size - 1)) == 0,
        b"hopscotch: size not a power of 2\0",
    );
    ht.hashfun = hashfun as c_char;
    match hashfun {
        HOPSCOTCH_HASH_FUN_DEFAULT => {
            ht.compare = None;
            ht.hash = None;
        }
        HOPSCOTCH_HASH_FUN_MIX => {
            ht.compare = None;
            ht.hash = Some(hmix);
        }
        HOPSCOTCH_STRING_HASH => {
            ht.compare = Some(vector_eql);
            ht.hash = Some(sxhash_simple_string_key);
        }
        HOPSCOTCH_VECTOR_HASH => {
            ht.compare = Some(vector_eql);
            ht.hash = Some(vector_sxhash);
        }
        _ => gc_assert(false, b"hopscotch: bad hash function\0"),
    }
    match bytes_per_value {
        0 => ht.get_value = None, // no value getter
        1 => ht.get_value = Some(get_val1),
        2 => ht.get_value = Some(get_val2),
        4 => ht.get_value = Some(get_val4),
        #[cfg(target_pointer_width = "64")]
        8 => ht.get_value = Some(get_val8),
        _ => gc_assert(false, b"hopscotch: bad value size\0"),
    }
    ht.count = 0;
    ht.rehashing = 0;
    ht.resized = 0;
    // Ensure that the first reset() doesn't do something screwy.
    ht.prev_size = size;
    ht.hit = SeekStats::default();
    ht.miss = SeekStats::default();
    ht.value_size = bytes_per_value as c_char;
    ht.keys = null_mut(); // forces allocation of backing storage
    realloc_table(ht, size, hop_range as i32);
}

/// Delete the storage associated with 'ht'.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hopscotch_destroy(ht: *mut HopscotchTable) {
    debug_assert!(!ht.is_null(), "ht must be non-null");
    // SAFETY: the caller provides a table from hopscotch_create.
    let ht = unsafe { &mut *ht };
    if ht.mem_size != 0 {
        // Free it, zero-filling if ever used.
        let fill = if ht.count != 0 { ht.mem_size } else { 0 };
        // SAFETY: ht.keys is a live block from cached_allocate.
        unsafe { cached_deallocate(ht.keys as *mut u8, fill) };
        ht.keys = null_mut();
        ht.hops = null_mut();
        ht.values = null_mut();
    }
}

/// Prepare 'ht' for re-use.  Same as CLRHASH.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hopscotch_reset(ht: *mut HopscotchTable) {
    debug_assert!(!ht.is_null(), "ht must be non-null");
    // SAFETY: as in hopscotch_destroy.
    let ht = unsafe { &mut *ht };
    if ht.count != 0 {
        // SAFETY: the block is mem_size bytes.
        unsafe { write_bytes(ht.keys as *mut u8, 0, ht.mem_size) };
        ht.count = 0;
    }
    // If the size exceeds twice the final size from the prior run,
    // or is the same size and was not enlarged, then downsize,
    // but don't go below a certain minimal size.
    let size = 1 + ht.mask as i32;
    if size > (ht.prev_size << 1)
        || (size == ht.prev_size && ht.resized == 0 && size > 8)
    {
        // Halve the size for the next GC cycle.
        realloc_table(ht, size >> 1, 0);
    }
    ht.prev_size = size;
    ht.resized = 0;
    // Possibly reset the hash function to the fast-but-dumb one.
    if ht.hashfun as i32 == HOPSCOTCH_HASH_FUN_DEFAULT {
        ht.hash = None;
    }
}

/// Double the size of 'ht'.  Called when an insertion overflows the
/// table.  Internal to the module: nothing outside uses it.
fn resize_up(ht: &mut HopscotchTable) {
    let mut size = ht.mask as i32 + 1; // logical bin count
    let old_max_index = ht.max_key_index();
    // SAFETY: zeroed is a valid blank table for hopscotch_create.
    let mut copy: HopscotchTable = unsafe { core::mem::zeroed() };

    // It's conceivable, however improbable, that there is a hash
    // function which causes more collisions at the new size than the
    // old size.  Due to the fixed hop range, failure to insert while
    // rehashing must be caught so that we can try again with a
    // larger size.  But usually this loop will execute exactly once.
    let mut i;
    loop {
        size *= 2;
        // SAFETY: copy is a local table.
        unsafe {
            hopscotch_create(
                &mut copy,
                ht.hashfun as i32,
                ht.value_size as i32,
                size,
                0,
            );
        }
        // Maybe change the hash function if it's the dumb one.
        if copy.hop_range > 16 && copy.hash.is_none() {
            copy.hash = Some(hmix);
        }
        copy.rehashing = 1; // causes insert() to return 0 on failure
        i = old_max_index;
        while i >= 0 {
            let k = ht.key(i);
            if k != 0 {
                let v = if ht.values.is_null() { 1 } else { ht.val(i) };
                if insert(&mut copy, k, v) == 0 {
                    break;
                }
            }
            i -= 1;
        }
        if i < 0 {
            break;
        }
        // SAFETY: copy is a live table; retry with a larger size.
        unsafe { hopscotch_destroy(&mut copy) };
    }

    // Zero-fill and release the old storage.
    // SAFETY: ht.keys is a live block from cached_allocate.
    unsafe { cached_deallocate(ht.keys as *mut u8, ht.mem_size) };

    // Move all of the data pointers from 'copy' into ht.  mem_size
    // is passed to bzero() when resetting the table, so definitely
    // be sure to use the new, not the old.  And of course _don't_
    // hopscotch_destroy() copy when done.
    ht.hash = copy.hash;
    ht.mem_size = copy.mem_size;
    ht.mask = copy.mask;
    ht.hop_range = copy.hop_range;
    ht.threshold = copy.threshold;
    ht.keys = copy.keys;
    ht.hops = copy.hops;
    ht.values = copy.values;
    ht.resized = 1;
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hopscotch_log_stats(
    _ht: *mut HopscotchTable,
    _tablename: *mut c_char,
) {
    // Only meaningful with HOPSCOTCH_INSTRUMENT, which is not
    // defined.
}

// ------------------------------------------------------------------
// Lookup and mutation.

/// Return an integer with 'n' low-order 1 bits.
fn bitmask_of_width(n: i32) -> u32 {
    // Shifting by 32 would be UB; n is always in 1..=31 here.
    0xFFFF_FFFFu32 >> (32 - n)
}

/// Add key/val to 'ht'.  'val' is ignored for a hash-set.
/// Key MUST NOT be present in the table.
fn insert(ht: &mut HopscotchTable, key: usize, val: isize) -> i32 {
    debug_assert!(key != 0);
    // Because a 1 bit in the hops bitmask indicates an occupied
    // cell, there is not a technical requirement to reserve a value
    // as the empty cell marker.  However the algorithms currently
    // make a simplifying assumption that a key of 0 means "not
    // found".
    //
    // 'desired_index' is where 'key' logically belongs, but it may
    // physically go in any cell to the right up to (range-1) away.
    let desired_index = (hash(ht, key) & ht.mask) as i32;
    if ht.key(desired_index) == 0 {
        // Instant win.  Allow rehash threshold to be exceeded.
        ht.put_pair(desired_index, key, val);
        ht.set_hop_bit(desired_index, 0);
        ht.count += 1;
        return ht.count;
    }
    if ht.rehashing == 0 && ht.count >= ht.threshold {
        resize_up(ht);
        return insert(ht, key, val);
    }
    // 'limit' is the inclusive bound on cell indices.
    let limit = ht.max_key_index();
    let mut free_index = desired_index;
    // While cell is occupied...
    loop {
        free_index += 1;
        if ht.key(free_index) == 0 {
            break;
        }
        if free_index == limit {
            // Fail if the rehash table is too small.
            if ht.rehashing != 0 {
                return 0;
            }
            resize_up(ht);
            return insert(ht, key, val);
        }
    }

    // 'free_index' is where *some* item could go, but it might be
    // too far away for this key.
    loop {
        let displacement = free_index - desired_index;
        if displacement < ht.hop_range {
            ht.put_pair(free_index, key, val);
            ht.set_hop_bit(desired_index, displacement);
            ht.count += 1;
            return ht.count;
        }
        // Find the empty cell furthest away from and to the left of
        // free_index, within the hop_range, that contains an item
        // that can be moved.
        let mut logical_bin = free_index - (ht.hop_range - 1);
        // limit is the max index (inclusive) of the available free
        // cells up to but excluding 'free_index'.
        let mut limit = free_index - 1;
        // In case free_index currently points to a physical bin "off
        // the end" of the logical bins, confine to the highest
        // logical bin, which is just the table mask.
        if limit >= ht.mask as i32 {
            limit = ht.mask as i32;
        }
        // Look at the low bits of the hop bits for each logical
        // cell: those indicate the physical cells "owned" by the
        // logical cell within the needed distance to the free cell.
        // If any are set, the leftmost bit is robbed to make room.
        let mut moved = false;
        while logical_bin <= limit {
            let displacement = free_index - logical_bin;
            let bits = ht.hop(logical_bin);
            let masked_bits = bits & bitmask_of_width(displacement);
            if masked_bits != 0 {
                // ffs() is 1-based; we want the 0-based bit index.
                let victim = masked_bits.trailing_zeros() as i32;
                let physical_elt = logical_bin + victim;
                // Relocate the contents of 'physical_elt' to
                // 'free_index'.
                let (k, v) = (ht.key(physical_elt), ht.val(physical_elt));
                ht.put_pair(free_index, k, v);
                ht.put_pair(physical_elt, 0, 0);
                // This logical bin no longer owns the index where
                // the victim was, but does own the index where it
                // got moved to.
                ht.set_hop(
                    logical_bin,
                    bits ^ ((1u32 << displacement) | (1u32 << victim)),
                );
                // Now free_index gets smaller, and we try again from
                // the top.
                free_index = physical_elt;
                moved = true;
                break;
            }
            logical_bin += 1;
        }
        if !moved {
            // Too many collisions and not enough room to move things
            // around.
            if ht.rehashing != 0 {
                return 0;
            }
            resize_up(ht);
            return insert(ht, key, val);
        }
    }
}

/// Add key/val to 'ht'.  'val' is ignored for a hash-set.
/// Key MUST NOT be present in the table.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hopscotch_insert(
    ht: *mut HopscotchTable,
    key: usize,
    val: isize,
) -> i32 {
    // SAFETY: the caller provides a table from hopscotch_create.
    debug_assert!(!ht.is_null(), "ht must be non-null");
    insert(unsafe { &mut *ht }, key, val)
}

/// Test for membership in a hashset.  Return 1 or 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hopscotch_containsp(ht: *mut HopscotchTable, key: usize) -> i32 {
    debug_assert!(!ht.is_null(), "ht must be non-null");
    debug_assert!(key != 0, "key must be nonzero (0 marks an empty cell)");
    // SAFETY: as above.
    let ht = unsafe { &*ht };
    let index = (hash(ht, key) & ht.mask) as i32;
    let mut bits = ht.hop(index);
    if let Some(cmp) = ht.compare {
        // Custom comparator
        let mut i = index;
        while bits != 0 {
            if bits & 1 != 0 {
                // SAFETY: stored comparator takes two uwords.
                if unsafe { cmp(ht.key(i), key) } != 0 {
                    return 1;
                }
            }
            bits >>= 1;
            i += 1;
        }
        return 0;
    }
    while bits != 0 {
        let off = bits.trailing_zeros() as i32;
        if ht.key(index + off) == key {
            return 1;
        }
        bits &= bits - 1;
    }
    0
}

/// Find the physical cell holding 'key' among the cells owned by
/// its logical bin, or None.
fn find(ht: &HopscotchTable, key: usize) -> Option<i32> {
    let index = (hash(ht, key) & ht.mask) as i32;
    let mut bits = ht.hop(index);
    if let Some(cmp) = ht.compare {
        // Custom comparator
        let mut i = index;
        while bits != 0 {
            if bits & 1 != 0 {
                // SAFETY: stored comparator takes two uwords.
                if unsafe { cmp(ht.key(i), key) } != 0 {
                    return Some(i);
                }
            }
            bits >>= 1;
            i += 1;
        }
        None
    } else {
        while bits != 0 {
            let off = bits.trailing_zeros() as i32;
            if ht.key(index + off) == key {
                return Some(index + off);
            }
            bits &= bits - 1;
        }
        None
    }
}

/// Return the value associated with 'key', or 'notfound' if not
/// found.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hopscotch_get(
    ht: *mut HopscotchTable,
    key: usize,
    notfound: isize,
) -> isize {
    debug_assert!(!ht.is_null(), "ht must be non-null");
    debug_assert!(key != 0, "key must be nonzero (0 marks an empty cell)");
    // SAFETY: as above.
    let ht = unsafe { &*ht };
    match find(ht, key) {
        Some(i) => ht.val(i),
        None => notfound,
    }
}

/// Return the address of the value associated with 'key', insert
/// 'key' with value 0 if it was not found.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hopscotch_get_ref(
    ht: *mut HopscotchTable,
    key: usize,
) -> *mut c_void {
    debug_assert!(!ht.is_null(), "ht must be non-null");
    debug_assert!(key != 0, "key must be nonzero (0 marks an empty cell)");
    // SAFETY: as above.
    let ht_mut = unsafe { &mut *ht };
    let index = match find(ht_mut, key) {
        Some(i) => i,
        None => {
            insert(ht_mut, key, 0);
            // SAFETY: the key was just inserted.
            return unsafe { hopscotch_get_ref(ht, key) };
        }
    };
    let i = index as usize;
    // SAFETY: the values area has 'size' elements of value_size
    // bytes at matching alignment.
    unsafe {
        match ht_mut.value_size as i32 {
            #[cfg(target_pointer_width = "64")]
            8 => ht_mut.values.add(i) as *mut c_void,
            4 => (ht_mut.values as *mut i32).add(i) as *mut c_void,
            2 => (ht_mut.values as *mut i16).add(i) as *mut c_void,
            1 => (ht_mut.values as *mut i8).add(i) as *mut c_void,
            _ => null_mut(),
        }
    }
}

/// Update or insert a key/value pair.  Return nonzero if the key
/// was inserted, or zero if the key existed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hopscotch_put(
    ht: *mut HopscotchTable,
    key: usize,
    val: isize,
) -> i32 {
    debug_assert!(!ht.is_null(), "ht must be non-null");
    debug_assert!(key != 0, "key must be nonzero (0 marks an empty cell)");
    // SAFETY: as above.
    let ht = unsafe { &mut *ht };
    match find(ht, key) {
        Some(i) => {
            ht.set_val(i, val);
            0
        }
        None => insert(ht, key, val),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hopscotch_delete(ht: *mut HopscotchTable, key: usize) -> i32 {
    debug_assert!(!ht.is_null(), "ht must be non-null");
    debug_assert!(key != 0, "key must be nonzero (0 marks an empty cell)");
    // SAFETY: as above.
    let ht = unsafe { &mut *ht };
    let logical_index = (hash(ht, key) & ht.mask) as i32;
    match find(ht, key) {
        None => 0,
        Some(physical_index) => {
            ht.set_key(physical_index, 0);
            ht.set_val(physical_index, 0);
            let bits = ht.hop(logical_index);
            ht.set_hop(
                logical_index,
                bits ^ (1u32 << (physical_index - logical_index)),
            );
            ht.count -= 1;
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_table(hashfun: i32, value_size: i32, size: i32) -> HopscotchTable {
        // SAFETY: zeroed is a valid blank table for create.
        let mut t: HopscotchTable = unsafe { core::mem::zeroed() };
        // SAFETY: t is a valid table.
        unsafe { hopscotch_create(&mut t, hashfun, value_size, size, 0) };
        t
    }

    fn t_get(t: &mut HopscotchTable, k: usize) -> isize {
        // SAFETY: t is valid.
        unsafe { hopscotch_get(t, k, -1) }
    }

    /// All in one test function: the allocator cache is global state,
    /// and the test harness runs tests on multiple threads.
    #[test]
    fn table() {
        // Basic map with resizes.
        let mut t = new_table(HOPSCOTCH_HASH_FUN_DEFAULT, core::mem::size_of::<isize>() as i32, 8);
        let n = 5000;
        for i in 1..=n {
            // SAFETY: t is valid; keys are nonzero.
            let count = unsafe { hopscotch_insert(&mut t, (2 * i + 1) as usize, i as isize) };
            assert_eq!(count, i);
        }
        for i in 1..=n {
            assert_eq!(t_get(&mut t, (2 * i + 1) as usize), i as isize);
        }
        assert_eq!(t_get(&mut t, 2), -1);
        // SAFETY: t is valid.
        unsafe {
            assert_eq!(hopscotch_containsp(&mut t, 3), 1);
            assert_eq!(hopscotch_containsp(&mut t, 2), 0);
            // put: update and insert
            assert_eq!(hopscotch_put(&mut t, 3, 111), 0);
            assert_eq!(hopscotch_get(&mut t, 3, -1), 111);
            assert!(hopscotch_put(&mut t, 2, 222) > 0);
            // delete
            assert_eq!(hopscotch_delete(&mut t, 3), 1);
            assert_eq!(hopscotch_delete(&mut t, 3), 0);
            assert_eq!(hopscotch_get(&mut t, 3, -1), -1);
            // get_ref
            let r = hopscotch_get_ref(&mut t, 5);
            assert_eq!(*(r as *mut isize), 2);
            *(r as *mut isize) = 55;
            assert_eq!(hopscotch_get(&mut t, 5, -1), 55);
            let r = hopscotch_get_ref(&mut t, 4); // absent: inserted 0
            assert_eq!(*(r as *mut isize), 0);
            // reset
            hopscotch_reset(&mut t);
            assert_eq!(hopscotch_get(&mut t, 5, -1), -1);
            assert_eq!(hopscotch_insert(&mut t, 5, 42), 1);
            assert_eq!(hopscotch_get(&mut t, 5, -1), 42);
            hopscotch_destroy(&mut t);
        }

        // Hashset (no values).
        let mut t = new_table(HOPSCOTCH_HASH_FUN_DEFAULT, 0, 8);
        // SAFETY: t is valid.
        unsafe {
            assert!(hopscotch_insert(&mut t, 7, 0) > 0);
            assert!(hopscotch_get(&mut t, 7, 0) > 0); // index+1
            assert_eq!(hopscotch_get(&mut t, 9, 0), 0);
            assert_eq!(hopscotch_containsp(&mut t, 7), 1);
            hopscotch_destroy(&mut t);
        }

        // Small values are stored truncated and read back
        // sign-extended.
        let mut t = new_table(HOPSCOTCH_HASH_FUN_DEFAULT, 1, 16);
        // SAFETY: t is valid.
        unsafe {
            hopscotch_insert(&mut t, 5, 200);
            assert_eq!(hopscotch_get(&mut t, 5, 0), -56); // 200 as int8
            hopscotch_destroy(&mut t);
        }

        // Mix hash function.
        let mut t = new_table(HOPSCOTCH_HASH_FUN_MIX, 8, 16);
        // SAFETY: t is valid.
        unsafe {
            for i in 1..=1000usize {
                hopscotch_insert(&mut t, i * 4096, (3 * i) as isize);
            }
            for i in 1..=1000usize {
                assert_eq!(hopscotch_get(&mut t, i * 4096, -1), (3 * i) as isize);
            }
            hopscotch_destroy(&mut t);
        }
    }
}
