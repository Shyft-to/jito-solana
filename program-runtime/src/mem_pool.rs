use {
    crate::execution_budget::{
        MAX_CALL_DEPTH, MAX_HEAP_FRAME_BYTES, MAX_INSTRUCTION_STACK_DEPTH_SIMD_0268,
        MIN_HEAP_FRAME_BYTES,
    },
    solana_sbpf::{aligned_memory::AlignedMemory, ebpf::HOST_ALIGN, vm::CallFrame},
    std::{
        array,
        cell::Cell,
        ops::{Deref, DerefMut},
        time::Instant,
    },
};

/// Cumulative counts and time of returning VM memory to the pool on one
/// thread, i.e. the zeroing [`Reset`] does in [`VmMemoryPool::put_stack`] and
/// [`VmMemoryPool::put_heap`]. Only puts that kept (and so zeroed) the memory
/// are counted. Read as before/after deltas around work done on the same
/// thread; see [`thread_vm_memory_reset_metrics`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmMemoryResetMetrics {
    /// Stacks returned and zeroed: one per VM execution, CPI callees included.
    pub stacks_reset: u64,
    /// Nanoseconds spent in `put_stack` for those stacks.
    pub stack_reset_ns: u64,
    /// Heaps returned and zeroed.
    pub heaps_reset: u64,
    /// Nanoseconds spent in `put_heap` for those heaps.
    pub heap_reset_ns: u64,
}

impl VmMemoryResetMetrics {
    const ZERO: Self = Self {
        stacks_reset: 0,
        stack_reset_ns: 0,
        heaps_reset: 0,
        heap_reset_ns: 0,
    };
}

thread_local! {
    // Kept apart from the thread's `VmMemoryPool` so that reading it never
    // creates a pool on a thread that runs no VM.
    static VM_MEMORY_RESET_METRICS: Cell<VmMemoryResetMetrics> =
        const { Cell::new(VmMemoryResetMetrics::ZERO) };
}

/// This thread's cumulative [`VmMemoryResetMetrics`]. `None` only if the
/// thread-local cannot be accessed, which is not expected: it is a
/// const-initialized `Cell` without a destructor.
pub fn thread_vm_memory_reset_metrics() -> Option<VmMemoryResetMetrics> {
    VM_MEMORY_RESET_METRICS.try_with(Cell::get).ok()
}

/// Adds the time since `started` to this thread's reset metrics via `update`.
fn record_reset(started: Instant, update: impl FnOnce(&mut VmMemoryResetMetrics, u64)) {
    let elapsed_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    let _ = VM_MEMORY_RESET_METRICS.try_with(|metrics| {
        let mut current = metrics.get();
        update(&mut current, elapsed_ns);
        metrics.set(current);
    });
}

trait Reset {
    fn reset(&mut self, len: usize);
}

struct Pool<T: Reset, const SIZE: usize> {
    items: [Option<T>; SIZE],
    next_empty: usize,
}

impl<T: Reset, const SIZE: usize> Pool<T, SIZE> {
    fn new(items: [T; SIZE]) -> Self {
        Self {
            items: items.map(|i| Some(i)),
            next_empty: SIZE,
        }
    }

    fn len(&self) -> usize {
        SIZE
    }

    fn get(&mut self) -> Option<T> {
        if self.next_empty == 0 {
            return None;
        }
        self.next_empty = self.next_empty.saturating_sub(1);
        self.items
            .get_mut(self.next_empty)
            .and_then(|item| item.take())
    }

    fn put(&mut self, mut value: T, len: usize) -> bool {
        self.items
            .get_mut(self.next_empty)
            .map(|item| {
                value.reset(len);
                item.replace(value);
                self.next_empty = self.next_empty.saturating_add(1);
                true
            })
            .unwrap_or(false)
    }
}

impl Reset for AlignedMemory<{ HOST_ALIGN }> {
    fn reset(&mut self, len: usize) {
        let slice = self.as_slice_mut();
        let len = len.min(slice.len());
        if let Some(head) = slice.get_mut(..len) {
            head.fill(0);
        }
    }
}

pub struct CallFrameBuffer(Box<[CallFrame; MAX_CALL_DEPTH]>);

impl Default for CallFrameBuffer {
    fn default() -> Self {
        let mut mem = Box::<[CallFrame; MAX_CALL_DEPTH]>::new_uninit();
        let ptr = mem.as_mut_ptr().cast::<CallFrame>();
        for i in 0..MAX_CALL_DEPTH {
            unsafe { ptr.add(i).write(CallFrame::default()) }
        }
        Self(unsafe { mem.assume_init() })
    }
}

impl Reset for CallFrameBuffer {
    fn reset(&mut self, _len: usize) {
        self.fill(CallFrame::default())
    }
}

impl Deref for CallFrameBuffer {
    type Target = [CallFrame];

    fn deref(&self) -> &Self::Target {
        self.0.as_slice()
    }
}

impl DerefMut for CallFrameBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.as_mut_slice()
    }
}

pub struct VmMemoryPool {
    stack: Pool<AlignedMemory<{ HOST_ALIGN }>, MAX_INSTRUCTION_STACK_DEPTH_SIMD_0268>,
    heap: Pool<AlignedMemory<{ HOST_ALIGN }>, MAX_INSTRUCTION_STACK_DEPTH_SIMD_0268>,
    call_frame: Pool<CallFrameBuffer, MAX_INSTRUCTION_STACK_DEPTH_SIMD_0268>,
}

impl VmMemoryPool {
    pub fn new() -> Self {
        Self {
            stack: Pool::new(array::from_fn(|_| {
                #[allow(clippy::arithmetic_side_effects)]
                AlignedMemory::zero_filled(solana_sbpf::vm::get_stack_frame_size() * MAX_CALL_DEPTH)
            })),
            heap: Pool::new(array::from_fn(|_| {
                AlignedMemory::zero_filled(MAX_HEAP_FRAME_BYTES as usize)
            })),
            call_frame: Pool::new(array::from_fn(|_| CallFrameBuffer::default())),
        }
    }

    pub fn stack_len(&self) -> usize {
        self.stack.len()
    }

    pub fn heap_len(&self) -> usize {
        self.heap.len()
    }

    #[allow(clippy::arithmetic_side_effects)]
    pub fn get_stack(&mut self, size: usize) -> AlignedMemory<{ HOST_ALIGN }> {
        debug_assert!(size == solana_sbpf::vm::get_stack_frame_size() * MAX_CALL_DEPTH);
        self.stack
            .get()
            .unwrap_or_else(|| AlignedMemory::zero_filled(size))
    }

    pub fn put_stack(&mut self, stack: AlignedMemory<{ HOST_ALIGN }>) -> bool {
        let len = stack.len();
        let started = Instant::now();
        let kept = self.stack.put(stack, len);
        if kept {
            record_reset(started, |metrics, elapsed_ns| {
                metrics.stacks_reset = metrics.stacks_reset.saturating_add(1);
                metrics.stack_reset_ns = metrics.stack_reset_ns.saturating_add(elapsed_ns);
            });
        }
        kept
    }

    pub fn get_heap(&mut self, heap_size: u32) -> AlignedMemory<{ HOST_ALIGN }> {
        debug_assert!((MIN_HEAP_FRAME_BYTES..=MAX_HEAP_FRAME_BYTES).contains(&heap_size));
        self.heap
            .get()
            .unwrap_or_else(|| AlignedMemory::zero_filled(MAX_HEAP_FRAME_BYTES as usize))
    }

    pub fn put_heap(&mut self, heap: AlignedMemory<{ HOST_ALIGN }>, mapped_len: usize) -> bool {
        let heap_size = heap.len();
        debug_assert!(
            heap_size >= MIN_HEAP_FRAME_BYTES as usize
                && heap_size <= MAX_HEAP_FRAME_BYTES as usize
        );
        debug_assert!(mapped_len <= heap_size);
        let started = Instant::now();
        let kept = self.heap.put(heap, mapped_len.min(heap_size));
        if kept {
            record_reset(started, |metrics, elapsed_ns| {
                metrics.heaps_reset = metrics.heaps_reset.saturating_add(1);
                metrics.heap_reset_ns = metrics.heap_reset_ns.saturating_add(elapsed_ns);
            });
        }
        kept
    }

    pub fn get_call_frames(&mut self) -> CallFrameBuffer {
        self.call_frame.get().unwrap_or_default()
    }

    pub fn put_call_frames(&mut self, call_frame: CallFrameBuffer) -> bool {
        self.call_frame.put(call_frame, 0)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[derive(Debug, Eq, PartialEq)]
    struct Item(u8, u8);
    impl Reset for Item {
        fn reset(&mut self, _len: usize) {
            self.1 = 0;
        }
    }

    #[test]
    fn test_heap_shrink_then_grow_stays_zeroed() {
        let mut pool = VmMemoryPool::new();
        let big = MAX_HEAP_FRAME_BYTES;
        let small = MIN_HEAP_FRAME_BYTES;

        let mut heap = pool.get_heap(big);
        heap.as_slice_mut().fill(0xaa);
        assert!(pool.put_heap(heap, big as usize));

        let mut heap = pool.get_heap(small);
        heap.as_slice_mut()
            .get_mut(..small as usize)
            .unwrap()
            .fill(0xbb);
        assert!(pool.put_heap(heap, small as usize));

        let heap = pool.get_heap(big);
        assert!(heap.as_slice().iter().all(|byte| *byte == 0));
    }

    fn stack_size() -> usize {
        solana_sbpf::vm::get_stack_frame_size().saturating_mul(MAX_CALL_DEPTH)
    }

    // The metrics are thread-local and each test runs on its own thread, so
    // the deltas below are exact.
    #[test]
    fn test_reset_metrics_count_kept_stack_and_heap_puts() {
        let mut pool = VmMemoryPool::new();
        let before = thread_vm_memory_reset_metrics().unwrap();

        let stack = pool.get_stack(stack_size());
        assert!(pool.put_stack(stack));
        let after_stack = thread_vm_memory_reset_metrics().unwrap();
        assert_eq!(
            after_stack.stacks_reset,
            before.stacks_reset.saturating_add(1)
        );
        // Zeroing the whole 256 KiB stack takes well over one clock tick.
        assert!(after_stack.stack_reset_ns > before.stack_reset_ns);
        assert_eq!(after_stack.heaps_reset, before.heaps_reset);
        assert_eq!(after_stack.heap_reset_ns, before.heap_reset_ns);

        let heap = pool.get_heap(MIN_HEAP_FRAME_BYTES);
        assert!(pool.put_heap(heap, MIN_HEAP_FRAME_BYTES as usize));
        let after_heap = thread_vm_memory_reset_metrics().unwrap();
        assert_eq!(
            after_heap.heaps_reset,
            after_stack.heaps_reset.saturating_add(1)
        );
        // 32 KiB of zeroing also takes well over one clock tick.
        assert!(after_heap.heap_reset_ns > after_stack.heap_reset_ns);
        assert_eq!(after_heap.stacks_reset, after_stack.stacks_reset);
        assert_eq!(after_heap.stack_reset_ns, after_stack.stack_reset_ns);
    }

    #[test]
    fn test_reset_metrics_ignore_puts_into_a_full_pool() {
        // A new pool is full, so these puts drop the memory without zeroing it.
        let mut pool = VmMemoryPool::new();
        let before = thread_vm_memory_reset_metrics().unwrap();
        assert!(!pool.put_stack(AlignedMemory::zero_filled(stack_size())));
        assert!(!pool.put_heap(
            AlignedMemory::zero_filled(MAX_HEAP_FRAME_BYTES as usize),
            MAX_HEAP_FRAME_BYTES as usize,
        ));
        assert_eq!(thread_vm_memory_reset_metrics().unwrap(), before);
    }

    #[test]
    fn test_pool() {
        let mut pool = Pool::<Item, 2>::new([Item(0, 1), Item(1, 1)]);
        assert_eq!(pool.get(), Some(Item(1, 1)));
        assert_eq!(pool.get(), Some(Item(0, 1)));
        assert_eq!(pool.get(), None);
        pool.put(Item(1, 1), 0);
        assert_eq!(pool.get(), Some(Item(1, 0)));
        pool.put(Item(2, 2), 0);
        pool.put(Item(3, 3), 0);
        assert!(!pool.put(Item(4, 4), 0));
        assert_eq!(pool.get(), Some(Item(3, 0)));
        assert_eq!(pool.get(), Some(Item(2, 0)));
        assert_eq!(pool.get(), None);
    }
}
