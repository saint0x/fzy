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
  char buffer[1024];
  (void)pthread_once(&fz_string_index_once, fz_string_index_bootstrap);
  pthread_rwlock_rdlock(&fz_string_lock);
  pthread_mutex_lock(&fz_heap_lock);
  int length = snprintf(buffer, sizeof(buffer),
    "{\"limit_bytes\":%zu,\"reserved_bytes\":%zu,\"live_bytes\":%zu,\"peak_live_bytes\":%zu,\"peak_reserved_bytes\":%zu,\"live_allocations\":%zu,\"growth_frozen\":%s,\"string_intern\":{\"limit_entries\":%zu,\"limit_payload_bytes\":%zu,\"retained_entries\":%d,\"retained_payload_bytes\":%zu,\"rejected_entries\":%llu,\"rejected_payload_bytes\":%llu}}",
    fz_heap_limit, fz_heap_reserved, fz_heap_live, fz_heap_peak_live,
    fz_heap_peak_reserved, fz_heap_allocations, fz_heap_growth_frozen ? "true" : "false",
    fz_dynamic_string_max_entries, fz_dynamic_string_max_payload_bytes,
    fz_dynamic_string_count, fz_dynamic_string_payload_bytes,
    (unsigned long long)fz_dynamic_string_rejected_entries,
    (unsigned long long)fz_dynamic_string_rejected_payload_bytes);
  pthread_mutex_unlock(&fz_heap_lock);
  pthread_rwlock_unlock(&fz_string_lock);
  if (length < 0 || (size_t)length >= sizeof(buffer)) abort();
  return fz_intern_slice(buffer, (size_t)length);
}

uintptr_t fz_native_mem_string_intern_limit_entries(void) {
  (void)pthread_once(&fz_string_index_once, fz_string_index_bootstrap);
  pthread_rwlock_rdlock(&fz_string_lock);
  size_t value = fz_dynamic_string_max_entries;
  pthread_rwlock_unlock(&fz_string_lock);
  return (uintptr_t)value;
}

uintptr_t fz_native_mem_string_intern_limit_payload_bytes(void) {
  (void)pthread_once(&fz_string_index_once, fz_string_index_bootstrap);
  pthread_rwlock_rdlock(&fz_string_lock);
  size_t value = fz_dynamic_string_max_payload_bytes;
  pthread_rwlock_unlock(&fz_string_lock);
  return (uintptr_t)value;
}

uintptr_t fz_native_mem_string_intern_retained_entries(void) {
  (void)pthread_once(&fz_string_index_once, fz_string_index_bootstrap);
  pthread_rwlock_rdlock(&fz_string_lock);
  size_t value = (size_t)fz_dynamic_string_count;
  pthread_rwlock_unlock(&fz_string_lock);
  return (uintptr_t)value;
}

uintptr_t fz_native_mem_string_intern_retained_payload_bytes(void) {
  (void)pthread_once(&fz_string_index_once, fz_string_index_bootstrap);
  pthread_rwlock_rdlock(&fz_string_lock);
  size_t value = fz_dynamic_string_payload_bytes;
  pthread_rwlock_unlock(&fz_string_lock);
  return (uintptr_t)value;
}

uintptr_t fz_native_mem_string_intern_rejected_entries(void) {
  (void)pthread_once(&fz_string_index_once, fz_string_index_bootstrap);
  pthread_rwlock_rdlock(&fz_string_lock);
  uint64_t value = fz_dynamic_string_rejected_entries;
  pthread_rwlock_unlock(&fz_string_lock);
  return (uintptr_t)value;
}

uintptr_t fz_native_mem_string_intern_rejected_payload_bytes(void) {
  (void)pthread_once(&fz_string_index_once, fz_string_index_bootstrap);
  pthread_rwlock_rdlock(&fz_string_lock);
  uint64_t value = fz_dynamic_string_rejected_payload_bytes;
  pthread_rwlock_unlock(&fz_string_lock);
  return (uintptr_t)value;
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

typedef enum fz_memory_pool_kind {
  FZ_MEMORY_POOL_REGION = 1,
  FZ_MEMORY_POOL_ARENA = 2,
} fz_memory_pool_kind;

typedef struct fz_memory_pool {
  struct fz_memory_pool* next;
  unsigned char* storage;
  size_t capacity;
  size_t used;
  size_t peak;
  size_t allocations;
  size_t overflows;
  size_t resets;
  int32_t handle;
  int32_t name_id;
  int32_t started_ms;
  int32_t generation;
  fz_memory_pool_kind kind;
} fz_memory_pool;

static pthread_mutex_t fz_memory_pool_lock = PTHREAD_MUTEX_INITIALIZER;
static fz_memory_pool* fz_memory_pools = NULL;
static int32_t fz_memory_pool_next_handle = 1;

static int32_t fz_memory_pool_count(size_t value) {
  return value > (size_t)INT32_MAX ? INT32_MAX : (int32_t)value;
}

static fz_memory_pool* fz_memory_pool_find_locked(int32_t handle, fz_memory_pool_kind kind) {
  for (fz_memory_pool* pool = fz_memory_pools; pool != NULL; pool = pool->next) {
    if (pool->handle == handle && pool->kind == kind) return pool;
  }
  return NULL;
}

static int32_t fz_memory_pool_open(
    fz_memory_pool_kind kind,
    int32_t name_id,
    int32_t capacity,
    int32_t started_ms) {
  if (capacity <= 0) {
    errno = EINVAL;
    return 0;
  }
  pthread_mutex_lock(&fz_owned_memory_lock);
  if (fz_owned_memory_frozen) {
    pthread_mutex_unlock(&fz_owned_memory_lock);
    errno = ENOMEM;
    return 0;
  }
  fz_memory_pool* pool = (fz_memory_pool*)fz_heap_try_malloc(sizeof(fz_memory_pool));
  if (pool == NULL) {
    pthread_mutex_unlock(&fz_owned_memory_lock);
    return 0;
  }
  unsigned char* storage = (unsigned char*)fz_heap_try_malloc((size_t)capacity);
  if (storage == NULL) {
    free(pool);
    pthread_mutex_unlock(&fz_owned_memory_lock);
    return 0;
  }
  pthread_mutex_unlock(&fz_owned_memory_lock);
  memset(storage, 0, (size_t)capacity);
  memset(pool, 0, sizeof(*pool));
  pool->storage = storage;
  pool->capacity = (size_t)capacity;
  pool->name_id = name_id;
  pool->started_ms = started_ms;
  pool->generation = 1;
  pool->kind = kind;

  pthread_mutex_lock(&fz_memory_pool_lock);
  if (fz_memory_pool_next_handle <= 0 || fz_memory_pool_next_handle == INT32_MAX) {
    pthread_mutex_unlock(&fz_memory_pool_lock);
    free(storage);
    free(pool);
    errno = ENOMEM;
    return 0;
  }
  pool->handle = fz_memory_pool_next_handle++;
  pool->next = fz_memory_pools;
  fz_memory_pools = pool;
  pthread_mutex_unlock(&fz_memory_pool_lock);
  return pool->handle;
}

static int32_t fz_memory_pool_alloc(
    fz_memory_pool_kind kind,
    int32_t handle,
    int32_t bytes) {
  pthread_mutex_lock(&fz_memory_pool_lock);
  fz_memory_pool* pool = fz_memory_pool_find_locked(handle, kind);
  if (pool == NULL) {
    pthread_mutex_unlock(&fz_memory_pool_lock);
    errno = EINVAL;
    return -1;
  }
  if (bytes <= 0) {
    if (pool->overflows != SIZE_MAX) pool->overflows++;
    pthread_mutex_unlock(&fz_memory_pool_lock);
    errno = EINVAL;
    return -1;
  }
  size_t alignment = FZ_DEFAULT_ALLOCATION_ALIGNMENT;
  size_t padding = (alignment - (pool->used & (alignment - 1))) & (alignment - 1);
  if (padding > pool->capacity - pool->used ||
      (size_t)bytes > pool->capacity - pool->used - padding) {
    if (pool->overflows != SIZE_MAX) pool->overflows++;
    pthread_mutex_unlock(&fz_memory_pool_lock);
    errno = ENOMEM;
    return -1;
  }
  size_t offset = pool->used + padding;
  pool->used = offset + (size_t)bytes;
  if (pool->used > pool->peak) pool->peak = pool->used;
  if (pool->allocations != SIZE_MAX) pool->allocations++;
  pthread_mutex_unlock(&fz_memory_pool_lock);
  return (int32_t)offset;
}

static int32_t fz_memory_pool_close(fz_memory_pool_kind kind, int32_t handle) {
  if (handle == 0) return 0;
  pthread_mutex_lock(&fz_memory_pool_lock);
  fz_memory_pool** cursor = &fz_memory_pools;
  while (*cursor != NULL && !((*cursor)->handle == handle && (*cursor)->kind == kind)) {
    cursor = &(*cursor)->next;
  }
  if (*cursor == NULL) {
    pthread_mutex_unlock(&fz_memory_pool_lock);
    errno = EINVAL;
    return -1;
  }
  fz_memory_pool* pool = *cursor;
  *cursor = pool->next;
  unsigned char* storage = pool->storage;
  size_t used = pool->used;
  pool->storage = NULL;
  pthread_mutex_unlock(&fz_memory_pool_lock);
  if (used != 0) memset(storage, 0, used);
  free(storage);
  free(pool);
  return 0;
}

static int32_t fz_memory_pool_reset(int32_t handle) {
  pthread_mutex_lock(&fz_memory_pool_lock);
  fz_memory_pool* pool = fz_memory_pool_find_locked(handle, FZ_MEMORY_POOL_ARENA);
  if (pool == NULL || pool->generation == INT32_MAX) {
    pthread_mutex_unlock(&fz_memory_pool_lock);
    errno = EINVAL;
    return -1;
  }
  if (pool->used != 0) memset(pool->storage, 0, pool->used);
  pool->used = 0;
  pool->generation++;
  if (pool->resets != SIZE_MAX) pool->resets++;
  pthread_mutex_unlock(&fz_memory_pool_lock);
  return 0;
}

typedef enum fz_memory_pool_stat {
  FZ_MEMORY_POOL_CAPACITY,
  FZ_MEMORY_POOL_USED,
  FZ_MEMORY_POOL_PEAK,
  FZ_MEMORY_POOL_ALLOCATIONS,
  FZ_MEMORY_POOL_OVERFLOWS,
  FZ_MEMORY_POOL_RESETS,
  FZ_MEMORY_POOL_GENERATION,
  FZ_MEMORY_POOL_STARTED_MS,
  FZ_MEMORY_POOL_NAME,
} fz_memory_pool_stat;

static int32_t fz_memory_pool_stat_value(
    fz_memory_pool_kind kind,
    int32_t handle,
    fz_memory_pool_stat stat) {
  pthread_mutex_lock(&fz_memory_pool_lock);
  fz_memory_pool* pool = fz_memory_pool_find_locked(handle, kind);
  int32_t value = -1;
  if (pool != NULL) {
    switch (stat) {
      case FZ_MEMORY_POOL_CAPACITY: value = fz_memory_pool_count(pool->capacity); break;
      case FZ_MEMORY_POOL_USED: value = fz_memory_pool_count(pool->used); break;
      case FZ_MEMORY_POOL_PEAK: value = fz_memory_pool_count(pool->peak); break;
      case FZ_MEMORY_POOL_ALLOCATIONS: value = fz_memory_pool_count(pool->allocations); break;
      case FZ_MEMORY_POOL_OVERFLOWS: value = fz_memory_pool_count(pool->overflows); break;
      case FZ_MEMORY_POOL_RESETS: value = fz_memory_pool_count(pool->resets); break;
      case FZ_MEMORY_POOL_GENERATION: value = pool->generation; break;
      case FZ_MEMORY_POOL_STARTED_MS: value = pool->started_ms; break;
      case FZ_MEMORY_POOL_NAME: value = pool->name_id; break;
    }
  }
  pthread_mutex_unlock(&fz_memory_pool_lock);
  if (value < 0) errno = EINVAL;
  return value;
}

static int32_t fz_memory_pool_access_u8(
    fz_memory_pool_kind kind,
    int32_t handle,
    int32_t offset,
    int32_t length,
    int32_t generation,
    int32_t index,
    int32_t value,
    int write) {
  pthread_mutex_lock(&fz_memory_pool_lock);
  fz_memory_pool* pool = fz_memory_pool_find_locked(handle, kind);
  if (pool == NULL || offset < 0 || length < 0 || index < 0 || index >= length ||
      generation != pool->generation || (size_t)offset > pool->used ||
      (size_t)length > pool->used - (size_t)offset) {
    pthread_mutex_unlock(&fz_memory_pool_lock);
    errno = EINVAL;
    return -1;
  }
  size_t address = (size_t)offset + (size_t)index;
  if (write) {
    if (value < 0 || value > 255) {
      pthread_mutex_unlock(&fz_memory_pool_lock);
      errno = EINVAL;
      return -1;
    }
    pool->storage[address] = (unsigned char)value;
  } else {
    value = (int32_t)pool->storage[address];
  }
  pthread_mutex_unlock(&fz_memory_pool_lock);
  return write ? 0 : value;
}

int32_t fz_native_mem_region_open(int32_t name_id, int32_t capacity, int32_t started_ms) {
  return fz_memory_pool_open(FZ_MEMORY_POOL_REGION, name_id, capacity, started_ms);
}
int32_t fz_native_mem_region_alloc(int32_t handle, int32_t bytes) {
  return fz_memory_pool_alloc(FZ_MEMORY_POOL_REGION, handle, bytes);
}
int32_t fz_native_mem_region_close(int32_t handle) {
  return fz_memory_pool_close(FZ_MEMORY_POOL_REGION, handle);
}
int32_t fz_native_mem_region_name(int32_t handle) {
  return fz_memory_pool_stat_value(FZ_MEMORY_POOL_REGION, handle, FZ_MEMORY_POOL_NAME);
}
int32_t fz_native_mem_region_capacity(int32_t handle) {
  return fz_memory_pool_stat_value(FZ_MEMORY_POOL_REGION, handle, FZ_MEMORY_POOL_CAPACITY);
}
int32_t fz_native_mem_region_used(int32_t handle) {
  return fz_memory_pool_stat_value(FZ_MEMORY_POOL_REGION, handle, FZ_MEMORY_POOL_USED);
}
int32_t fz_native_mem_region_peak(int32_t handle) {
  return fz_memory_pool_stat_value(FZ_MEMORY_POOL_REGION, handle, FZ_MEMORY_POOL_PEAK);
}
int32_t fz_native_mem_region_allocations(int32_t handle) {
  return fz_memory_pool_stat_value(FZ_MEMORY_POOL_REGION, handle, FZ_MEMORY_POOL_ALLOCATIONS);
}
int32_t fz_native_mem_region_overflows(int32_t handle) {
  return fz_memory_pool_stat_value(FZ_MEMORY_POOL_REGION, handle, FZ_MEMORY_POOL_OVERFLOWS);
}
int32_t fz_native_mem_region_generation(int32_t handle) {
  return fz_memory_pool_stat_value(FZ_MEMORY_POOL_REGION, handle, FZ_MEMORY_POOL_GENERATION);
}
int32_t fz_native_mem_region_started_ms(int32_t handle) {
  return fz_memory_pool_stat_value(FZ_MEMORY_POOL_REGION, handle, FZ_MEMORY_POOL_STARTED_MS);
}
int32_t fz_native_mem_region_read_u8(
    int32_t handle, int32_t offset, int32_t length, int32_t generation, int32_t index) {
  return fz_memory_pool_access_u8(
      FZ_MEMORY_POOL_REGION, handle, offset, length, generation, index, 0, 0);
}
int32_t fz_native_mem_region_write_u8(
    int32_t handle, int32_t offset, int32_t length, int32_t generation, int32_t index, int32_t value) {
  return fz_memory_pool_access_u8(
      FZ_MEMORY_POOL_REGION, handle, offset, length, generation, index, value, 1);
}

int32_t fz_native_mem_arena_open(int32_t capacity) {
  return fz_memory_pool_open(FZ_MEMORY_POOL_ARENA, 0, capacity, 0);
}
int32_t fz_native_mem_arena_alloc(int32_t handle, int32_t bytes) {
  return fz_memory_pool_alloc(FZ_MEMORY_POOL_ARENA, handle, bytes);
}
int32_t fz_native_mem_arena_reset(int32_t handle) { return fz_memory_pool_reset(handle); }
int32_t fz_native_mem_arena_close(int32_t handle) {
  return fz_memory_pool_close(FZ_MEMORY_POOL_ARENA, handle);
}
int32_t fz_native_mem_arena_capacity(int32_t handle) {
  return fz_memory_pool_stat_value(FZ_MEMORY_POOL_ARENA, handle, FZ_MEMORY_POOL_CAPACITY);
}
int32_t fz_native_mem_arena_used(int32_t handle) {
  return fz_memory_pool_stat_value(FZ_MEMORY_POOL_ARENA, handle, FZ_MEMORY_POOL_USED);
}
int32_t fz_native_mem_arena_peak(int32_t handle) {
  return fz_memory_pool_stat_value(FZ_MEMORY_POOL_ARENA, handle, FZ_MEMORY_POOL_PEAK);
}
int32_t fz_native_mem_arena_allocations(int32_t handle) {
  return fz_memory_pool_stat_value(FZ_MEMORY_POOL_ARENA, handle, FZ_MEMORY_POOL_ALLOCATIONS);
}
int32_t fz_native_mem_arena_overflows(int32_t handle) {
  return fz_memory_pool_stat_value(FZ_MEMORY_POOL_ARENA, handle, FZ_MEMORY_POOL_OVERFLOWS);
}
int32_t fz_native_mem_arena_resets(int32_t handle) {
  return fz_memory_pool_stat_value(FZ_MEMORY_POOL_ARENA, handle, FZ_MEMORY_POOL_RESETS);
}
int32_t fz_native_mem_arena_generation(int32_t handle) {
  return fz_memory_pool_stat_value(FZ_MEMORY_POOL_ARENA, handle, FZ_MEMORY_POOL_GENERATION);
}
int32_t fz_native_mem_arena_read_u8(
    int32_t handle, int32_t offset, int32_t length, int32_t generation, int32_t index) {
  return fz_memory_pool_access_u8(
      FZ_MEMORY_POOL_ARENA, handle, offset, length, generation, index, 0, 0);
}
int32_t fz_native_mem_arena_write_u8(
    int32_t handle, int32_t offset, int32_t length, int32_t generation, int32_t index, int32_t value) {
  return fz_memory_pool_access_u8(
      FZ_MEMORY_POOL_ARENA, handle, offset, length, generation, index, value, 1);
}
"#);
    out
}
