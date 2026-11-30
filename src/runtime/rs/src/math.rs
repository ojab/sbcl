//! Port of math.c: support for division by constant integers using
//! multiplication, based on "Division by Invariant Integers using
//! Multiplication" by Granlund and Montgomery; this expression of the
//! algorithms is taken from the PowerPC Compiler Writer's Guide.
//!
//! All arithmetic on the intermediate quantities is u32 with explicit
//! wrapping, exactly matching the C unsigned semantics.

/// Corresponds to C `struct magics`.
#[repr(C)]
pub struct Magics {
    pub m: i32, // magic number
    pub s: i32, // shift amount
}

/// Corresponds to C `struct magicu`.
#[repr(C)]
pub struct Magicu {
    pub m: u32, // magic number
    pub a: i32, // "add" indicator
    pub s: i32, // shift amount
}

fn sdiv_magic32(d: i32) -> Magics {
    // must have 2 <= d <= 2^31-1 or -2^31 <= d <= -2
    const TWO31: u32 = 1 << 31;
    let ad: u32 = d.wrapping_abs() as u32;
    let t: u32 = TWO31.wrapping_add((d as u32) >> 31);
    let anc: u32 = t - 1 - t % ad; // absolute value of nc
    let mut p: i32 = 31;
    let mut q1: u32 = TWO31 / anc; // q1 = 2^p/|nc|
    let mut r1: u32 = TWO31 - q1 * anc; // r1 = rem(2^p,|nc|)
    let mut q2: u32 = TWO31 / ad; // q2 = 2^p/|d|
    let mut r2: u32 = TWO31 - q2 * ad; // r2 = rem(2^p,|d|)
    loop {
        p += 1;
        q1 = q1.wrapping_mul(2);
        r1 = r1.wrapping_mul(2);
        if r1 >= anc {
            // must be unsigned comparison
            q1 = q1.wrapping_add(1);
            r1 = r1.wrapping_sub(anc);
        }
        q2 = q2.wrapping_mul(2);
        r2 = r2.wrapping_mul(2);
        if r2 >= ad {
            q2 = q2.wrapping_add(1);
            r2 = r2.wrapping_sub(ad);
        }
        let delta: u32 = ad - r2;
        if !(q1 < delta || (q1 == delta && r1 == 0)) {
            break;
        }
    }
    let mut m = q2.wrapping_add(1) as i32; // resulting magic number
    if d < 0 {
        m = m.wrapping_neg();
    }
    Magics { m, s: p - 32 } // resulting shift
}

fn udiv_magic32(d: u32) -> Magicu {
    // must have 1 <= d <= 2^32-1
    let mut a: i32 = 0; // "add" indicator
    let nc: u32 = !0u32 - d.wrapping_neg() % d;
    let mut p: i32 = 31;
    let mut q1: u32 = 0x8000_0000 / nc; // q1 = 2^p/nc
    let mut r1: u32 = 0x8000_0000 - q1 * nc; // r1 = rem(2^p,nc)
    let mut q2: u32 = 0x7FFF_FFFF / d; // q2 = (2^p-1)/d
    let mut r2: u32 = 0x7FFF_FFFF - q2 * d; // r2 = rem((2^p-1),d)
    loop {
        p += 1;
        if r1 >= nc.wrapping_sub(r1) {
            q1 = q1.wrapping_mul(2).wrapping_add(1);
            r1 = r1.wrapping_mul(2).wrapping_sub(nc);
        } else {
            q1 = q1.wrapping_mul(2);
            r1 = r1.wrapping_mul(2);
        }
        if r2.wrapping_add(1) >= d.wrapping_sub(r2) {
            if q2 >= 0x7FFF_FFFF {
                a = 1;
            }
            q2 = q2.wrapping_mul(2).wrapping_add(1);
            r2 = r2.wrapping_mul(2).wrapping_add(1).wrapping_sub(d);
        } else {
            if q2 >= 0x8000_0000 {
                a = 1;
            }
            q2 = q2.wrapping_mul(2);
            r2 = r2.wrapping_mul(2).wrapping_add(1);
        }
        let delta: u32 = d - 1 - r2;
        if !(p < 64 && (q1 < delta || (q1 == delta && r1 == 0))) {
            break;
        }
    }
    Magicu {
        m: q2.wrapping_add(1), // resulting magic number
        a,
        s: p - 32, // resulting shift
    }
}

/// # Safety
///
/// MAG must point to a writable `struct magics` (see math.h usage in
/// src/compiler/generic/utils.lisp).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn compute_sdiv_magic32(d: i32, mag: *mut Magics) {
    // Caller contract: a writable struct magics, and a divisor in the
    // documented range (2 <= d <= 2^31-1 or -2^31 <= d <= -2).
    debug_assert!(!mag.is_null(), "mag must be non-null");
    debug_assert!(d.unsigned_abs() >= 2, "divisor out of range: {d}");
    // The only unsafe operation is turning the pointer into a
    // reference; the write below is safe code.
    match unsafe { mag.as_mut() } { // SAFETY: per the enclosing function's contract.
        Some(mag) => *mag = sdiv_magic32(d),
        None => crate::support::lose(b"compute_sdiv_magic32: null mag\0"),
    }
}

/// # Safety
///
/// MAGU must point to a writable `struct magicu`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn compute_udiv_magic32(d: u32, magu: *mut Magicu) {
    // Caller contract: a writable struct magicu, and d >= 1.
    debug_assert!(!magu.is_null(), "magu must be non-null");
    debug_assert!(d >= 1, "divisor must be positive");
    match unsafe { magu.as_mut() } { // SAFETY: per the enclosing function's contract.
        Some(magu) => *magu = udiv_magic32(d),
        None => crate::support::lose(b"compute_udiv_magic32: null magu\0"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    // The quotient sequences the compiler backends use with these
    // magic numbers (see udiv32-via-multiply in
    // src/compiler/x86-64/arith.lisp for the unsigned one).

    fn udiv_via_magic(n: u32, m: u32, a: i32, s: i32) -> u32 {
        if a == 0 {
            ((n as u64 * m as u64) >> (32 + s)) as u32
        } else {
            let q = (n as u64 * m as u64) >> 32;
            let t = ((n as u64 - q) >> 1) + q;
            (t >> (s - 1)) as u32
        }
    }

    fn sdiv_via_magic(n: i32, d: i32, m: i32, s: i32) -> i32 {
        let mut q = (m as i64 * n as i64) >> 32; // mulhs
        if m < 0 && d > 0 {
            q += n as i64;
        }
        if m > 0 && d < 0 {
            q -= n as i64;
        }
        q >>= s; // arithmetic shift
        if q < 0 {
            q += 1; // round toward zero
        }
        q as i32
    }

    // Same LCG as tests/div-magic.pure.lisp, for reproducibility.
    struct Rand(u64);
    impl Rand {
        fn next(&mut self, limit: u64) -> u64 {
            self.0 = (self.0 * 1103515245 + 12345) % (1 << 31);
            (self.0 >> 8) % limit
        }
    }

    /// How much of the property space to explore.  Miri interprets
    /// roughly two orders of magnitude slower and exists to find UB,
    /// not to re-verify arithmetic that the native run already covers,
    /// so the sweeps shrink there.
    const DIVISORS: u64 = if cfg!(miri) { 40 } else { 1000 };
    const RANDOM_DIVISORS: usize = if cfg!(miri) { 8 } else { 200 };
    const RANDOM_DIVIDENDS: usize = if cfg!(miri) { 4 } else { 20 };
    const GRID_MAX: usize = 48;

    /// Fill OUT with the dividends to try for divisor D, returning how
    /// many were written.  Deliberately allocation-free: this runs once
    /// per divisor, tens of thousands of times overall.
    fn dividend_grid(d: u64, limit: u64, rand: &mut Rand, out: &mut [u64; GRID_MAX]) -> usize {
        let mut n = 0usize;
        macro_rules! push {
            ($v:expr) => {{
                let v = $v;
                if v <= limit && n < GRID_MAX {
                    out[n] = v;
                    n += 1;
                }
            }};
        }
        push!(0);
        push!(1);
        push!(2);
        push!(3);
        for k in [1u64, 2, 3, 5, 100, 65536] {
            push!(k.wrapping_mul(d).wrapping_sub(1));
            push!(k * d);
            push!(k * d + 1);
        }
        push!((1 << 31) - 1);
        push!(1 << 31);
        push!((1 << 31) + 1);
        push!(limit - 1);
        push!(limit);
        for _ in 0..RANDOM_DIVIDENDS {
            push!(rand.next(limit));
        }
        n
    }

    #[test]
    fn udiv_property() {
        let mut rand = Rand(42);
        let mut divisors: Vec<u64> = (2u64..=DIVISORS)
            .chain([
                65535, 65536, 65537, 1000003, 0x1234_5678, 0x7FFF_FFFF,
                0x8000_0000, 0x8000_0001, 0xFFFF_FFFE, 0xFFFF_FFFF,
            ])
            .collect();
        divisors.extend((0..RANDOM_DIVISORS).map(|_| rand.next(0xFFFF_FFFF) + 1));
        let mut grid = [0u64; GRID_MAX];
        for d in divisors {
            let Magicu { m, a, s } = udiv_magic32(d as u32);
            assert!(s <= 32, "d={}", d);
            let count = dividend_grid(d, 0xFFFF_FFFF, &mut rand, &mut grid);
            for &n in &grid[..count] {
                assert_eq!(
                    udiv_via_magic(n as u32, m, a, s) as u64,
                    n / d,
                    "d={} n={} <m,a,s>={:?}",
                    d,
                    n,
                    (m, a, s)
                );
            }
        }
    }

    #[test]
    fn sdiv_property() {
        let mut rand = Rand(43);
        let divisors = (2i64..=DIVISORS as i64)
            .chain((2i64..=DIVISORS as i64).map(|i| -i))
            .chain([1000003, -1000003, 0x7FFF_FFFF, -0x8000_0000]);
        let mut grid = [0u64; GRID_MAX];
        for d in divisors {
            let Magics { m, s } = sdiv_magic32(d as i32);
            assert!((0..=31).contains(&s), "d={}", d);
            let count = dividend_grid(d.unsigned_abs(), 1 << 31, &mut rand, &mut grid);
            for &n in &grid[..count] {
                for n in [n as i64, -(n as i64)] {
                    let n = n.clamp(-(1 << 31), (1 << 31) - 1);
                    assert_eq!(
                        sdiv_via_magic(n as i32, d as i32, m, s) as i64,
                        n / d, // Rust division truncates, like C99
                        "d={} n={} <m,s>={:?}",
                        d,
                        n,
                        (m, s)
                    );
                }
            }
        }
    }

    #[test]
    fn golden() {
        // Published Hacker's Delight values; also pinned through the
        // real ABI by tests/div-magic.pure.lisp.
        let g = sdiv_magic32(3);
        assert_eq!((g.m as u32, g.s), (0x5555_5556, 0));
        let g = sdiv_magic32(7);
        assert_eq!((g.m as u32, g.s), (0x9249_2493, 2));
        let g = udiv_magic32(3);
        assert_eq!((g.m, g.a, g.s), (0xAAAA_AAAB, 0, 1));
        let g = udiv_magic32(7);
        assert_eq!((g.m, g.a, g.s), (0x2492_4925, 1, 3));
        let g = udiv_magic32(10);
        assert_eq!((g.m, g.a, g.s), (0xCCCC_CCCD, 0, 3));
        // Degenerate d=1: does not fit the vop formula, but must not
        // regress either (the compiler folds /1 away before this).
        let g = udiv_magic32(1);
        assert_eq!((g.m, g.a, g.s), (0, 1, 0));
    }
}
