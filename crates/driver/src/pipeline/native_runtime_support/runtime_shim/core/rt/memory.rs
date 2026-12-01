pub(super) fn section() -> String {
    let mut out = format!(
        "#define FZ_DEFAULT_ALLOCATION_ALIGNMENT {}\n",
        ast::PORTABLE_SIMD_ALIGNMENT
    );
    out.push_str(r#"
#include <stddef.h>

// Only explicit FZY allocations belong to this registry. Runtime stores and
// foreign libraries have separate owners; their bytes are not hidden in these counters.
typedef struct fz_owned_allocation {
  struct fz_owned_allocation* next;
  void* payload;
  size_t payload_bytes;
} fz_owned_allocation;

#define FZ_OWNED_ALLOCATION_BUCKETS 1024
static fz_owned_allocation* fz_owned_allocations[FZ_OWNED_ALLOCATION_BUCKETS];
static pthread_mutex_t fz_owned_memory_lock = PTHREAD_MUTEX_INITIALIZER;
static uintptr_t fz_owned_live_bytes = 0;
static uintptr_t fz_owned_peak_bytes = 0;
static uintptr_t fz_owned_live_allocations = 0;
static int fz_owned_memory_frozen = 0;

static size_t fz_owned_memory_bucket(uintptr_t ptr) {
  return (size_t)((ptr >> 4) % FZ_OWNED_ALLOCATION_BUCKETS);
}

static uintptr_t fz_owned_allocate(uintptr_t size, uintptr_t alignment, int zeroed) {
  if (alignment < sizeof(void*) || (alignment & (alignment - 1)) != 0) {
    errno = EINVAL;
    return 0;
  }
  size_t payload_bytes = size == 0 ? 1 : (size_t)size;
  if (payload_bytes > SIZE_MAX - sizeof(fz_owned_allocation) ||
      alignment - 1 > SIZE_MAX - sizeof(fz_owned_allocation) - payload_bytes) {
    errno = ENOMEM;
    return 0;
  }
  pthread_mutex_lock(&fz_owned_memory_lock);
  if (fz_owned_memory_frozen || size > UINTPTR_MAX - fz_owned_live_bytes ||
      fz_owned_live_allocations == UINTPTR_MAX) {
    pthread_mutex_unlock(&fz_owned_memory_lock);
    errno = ENOMEM;
    return 0;
  }
  size_t total = sizeof(fz_owned_allocation) + (size_t)alignment - 1 + payload_bytes;
  fz_owned_allocation* entry = (fz_owned_allocation*)fz_heap_try_malloc(total);
  if (entry == NULL) {
    pthread_mutex_unlock(&fz_owned_memory_lock);
    return 0;
  }
  uintptr_t start = (uintptr_t)(entry + 1);
  uintptr_t address = (start + alignment - 1) & ~(alignment - 1);
  entry->payload = (void*)address;
  entry->payload_bytes = (size_t)size;
  size_t bucket = fz_owned_memory_bucket(address);
  entry->next = fz_owned_allocations[bucket];
  fz_owned_allocations[bucket] = entry;
  if (zeroed) memset(entry->payload, 0, payload_bytes);
  fz_owned_live_bytes += size;
  if (fz_owned_live_bytes > fz_owned_peak_bytes) fz_owned_peak_bytes = fz_owned_live_bytes;
  fz_owned_live_allocations++;
  pthread_mutex_unlock(&fz_owned_memory_lock);
  return address;
}

uintptr_t fz_native_alloc(uintptr_t size) {
  return fz_owned_allocate(size, _Alignof(max_align_t) < FZ_DEFAULT_ALLOCATION_ALIGNMENT ? FZ_DEFAULT_ALLOCATION_ALIGNMENT : _Alignof(max_align_t), 0);
}

uintptr_t fz_native_mem_alloc_zeroed(uintptr_t size) {
  return fz_owned_allocate(size, _Alignof(max_align_t) < FZ_DEFAULT_ALLOCATION_ALIGNMENT ? FZ_DEFAULT_ALLOCATION_ALIGNMENT : _Alignof(max_align_t), 1);
}

uintptr_t fz_native_mem_alloc_aligned(uintptr_t size, uintptr_t alignment) {
  return fz_owned_allocate(size, alignment, 0);
}

void fz_native_free(uintptr_t ptr) {
  if (ptr == 0) return;
  pthread_mutex_lock(&fz_owned_memory_lock);
  size_t bucket = fz_owned_memory_bucket(ptr);
  fz_owned_allocation** cursor = &fz_owned_allocations[bucket];
  while (*cursor != NULL && (*cursor)->payload != (void*)ptr) cursor = &(*cursor)->next;
  if (*cursor == NULL) {
    // A foreign pointer needs its provider's deallocator, never a guessed header.
    pthread_mutex_unlock(&fz_owned_memory_lock);
    fprintf(stderr, "free requires the base of a live FZY allocation\n");
    abort();
  }
  fz_owned_allocation* entry = *cursor;
  *cursor = entry->next;
  fz_owned_live_bytes -= entry->payload_bytes;
  fz_owned_live_allocations--;
  free(entry);
  pthread_mutex_unlock(&fz_owned_memory_lock);
}

void fz_native_mem_freeze(void) {
  pthread_mutex_lock(&fz_owned_memory_lock);
  fz_owned_memory_frozen = 1;
  pthread_mutex_unlock(&fz_owned_memory_lock);
  fz_native_mem_heap_freeze_growth();
}

void fz_native_mem_unfreeze(void) {
  pthread_mutex_lock(&fz_owned_memory_lock);
  fz_owned_memory_frozen = 0;
  pthread_mutex_unlock(&fz_owned_memory_lock);
  fz_native_mem_heap_unfreeze_growth();
}

int32_t fz_native_mem_heap_stats_json(void) {
  char buffer[512];
  pthread_mutex_lock(&fz_heap_lock);
  int length = snprintf(buffer, sizeof(buffer),
    "{\"limit_bytes\":%zu,\"reserved_bytes\":%zu,\"live_bytes\":%zu,\"peak_live_bytes\":%zu,\"peak_reserved_bytes\":%zu,\"live_allocations\":%zu,\"growth_frozen\":%s}",
    fz_heap_limit, fz_heap_reserved, fz_heap_live, fz_heap_peak_live,
    fz_heap_peak_reserved, fz_heap_allocations, fz_heap_growth_frozen ? "true" : "false");
  pthread_mutex_unlock(&fz_heap_lock);
  if (length < 0 || (size_t)length >= sizeof(buffer)) abort();
  return fz_intern_slice(buffer, (size_t)length);
}

int32_t fz_native_mem_is_null(uintptr_t ptr) { return ptr == 0; }

int32_t fz_native_mem_is_frozen(void) {
  pthread_mutex_lock(&fz_owned_memory_lock);
  int32_t frozen = fz_owned_memory_frozen;
  pthread_mutex_unlock(&fz_owned_memory_lock);
  return frozen;
}

uintptr_t fz_native_mem_live_bytes(void) {
  pthread_mutex_lock(&fz_owned_memory_lock);
  uintptr_t bytes = fz_owned_live_bytes;
  pthread_mutex_unlock(&fz_owned_memory_lock);
  return bytes;
}

uintptr_t fz_native_mem_peak_bytes(void) {
  pthread_mutex_lock(&fz_owned_memory_lock);
  uintptr_t bytes = fz_owned_peak_bytes;
  pthread_mutex_unlock(&fz_owned_memory_lock);
  return bytes;
}

uintptr_t fz_native_mem_live_allocations(void) {
  pthread_mutex_lock(&fz_owned_memory_lock);
  uintptr_t count = fz_owned_live_allocations;
  pthread_mutex_unlock(&fz_owned_memory_lock);
  return count;
}
"#);
    out
}
