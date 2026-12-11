use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};

/// 2.5 MiB `.bss` static bump arena for `ui-sbm` (`sbm-gfx` `Framebuffer` + `TextRenderer` glyph cache).
/// Lives strictly in `.bss` (zero bytes added to ELF binary size on disk).
const ARENA_BYTES: usize = 2_621_440;

#[repr(align(16))]
struct Arena(UnsafeCell<[u8; ARENA_BYTES]>);

// SAFETY: Single-threaded EL0 `ui-sbm` accesses disjoint ranges bumped atomically via `CURSOR`.
unsafe impl Sync for Arena {}

static ARENA: Arena = Arena(UnsafeCell::new([0u8; ARENA_BYTES]));
static CURSOR: AtomicUsize = AtomicUsize::new(0);

/// Minimal zero-fragmentation bump allocator for EL0 `ui-sbm`.
pub struct BumpAlloc;

// SAFETY: Returns unique, aligned, non-overlapping pointers inside `ARENA` or null on exhaustion.
unsafe impl GlobalAlloc for BumpAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(16);
        let size = layout.size();
        loop {
            let cur = CURSOR.load(Ordering::Relaxed);
            let aligned = (cur.saturating_add(align - 1)) & !(align - 1);
            let Some(next) = aligned.checked_add(size) else {
                return core::ptr::null_mut();
            };
            if next > ARENA_BYTES {
                return core::ptr::null_mut();
            }
            if CURSOR
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                // SAFETY: `aligned..next` is uniquely reserved inside `ARENA`.
                return unsafe { (ARENA.0.get() as *mut u8).add(aligned) };
            }
        }
    }

    // SAFETY: Bump allocator retains arena until Space exit; no-op dealloc is sound.
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}
