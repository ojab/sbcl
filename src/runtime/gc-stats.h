/*
 * GC pause statistics.  The variables are defined in thread.c; the
 * stop-the-world code that updates them used to live there too, and after
 * it moved to stop-the-world.c it no longer saw the enablement below.
 * Both files include this header instead.
 */
#ifndef SBCL_GC_STATS_H
#define SBCL_GC_STATS_H

#if !defined COLLECT_GC_STATS && \
  defined LISP_FEATURE_LINUX && defined LISP_FEATURE_SB_THREAD && defined LISP_FEATURE_64_BIT
#define COLLECT_GC_STATS
#endif

#ifdef COLLECT_GC_STATS
#include <time.h>
extern struct timespec gc_start_time;
extern long stw_elapsed, stw_min_duration, stw_max_duration, stw_sum_duration,
    gc_min_duration, gc_max_duration, gc_sum_duration;
extern int show_gc_stats, n_gcs_done;
#endif

#endif /* SBCL_GC_STATS_H */
