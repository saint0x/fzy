
int32_t fz_native_mem_heap_is_native(void) { return 1; }
int32_t fz_native_mem_heap_set_limit(uintptr_t limit) {
  pthread_mutex_lock(&fz_heap_lock);
  int allowed = limit >= fz_heap_reserved && (!fz_heap_growth_frozen || limit <= fz_heap_limit);
  if (allowed) fz_heap_limit = limit;
  pthread_mutex_unlock(&fz_heap_lock);
  return allowed;
}
int32_t fz_native_mem_heap_reserve(uintptr_t capacity) {
  pthread_mutex_lock(&fz_heap_lock);
  size_t page = fz_heap_pages();
  size_t target = capacity & ~(page - 1);
  int result = 0;
  if (target >= fz_heap_reserved && capacity <= fz_heap_limit) {
    result = target == fz_heap_reserved || fz_heap_map(target - fz_heap_reserved);
  }
  pthread_mutex_unlock(&fz_heap_lock);
  return result;
}
void fz_native_mem_heap_require_limit(uintptr_t capacity) {
  pthread_mutex_lock(&fz_heap_lock);
  size_t target = capacity & ~(fz_heap_pages() - 1);
  int allowed = target >= fz_heap_reserved && (!fz_heap_growth_frozen || capacity <= fz_heap_limit);
  if (allowed) {
    fz_heap_limit = capacity;
    allowed = target == fz_heap_reserved || fz_heap_map(target - fz_heap_reserved);
  }
  pthread_mutex_unlock(&fz_heap_lock);
  if (!allowed) {
    static const char message[] = "FZY physical heap limit cannot cover current storage or cannot be reserved\n";
    (void)write(STDERR_FILENO, message, sizeof(message) - 1);
    abort();
  }
}
void fz_native_mem_heap_require_budget(int32_t capacity) {
  if (capacity <= 0) fz_heap_exhausted();
  fz_native_mem_heap_require_limit((uintptr_t)capacity);
}
void fz_native_mem_heap_freeze_growth(void) {
  pthread_mutex_lock(&fz_heap_lock);
  fz_heap_growth_frozen = 1;
  pthread_mutex_unlock(&fz_heap_lock);
}
void fz_native_mem_heap_unfreeze_growth(void) {
  pthread_mutex_lock(&fz_heap_lock);
  fz_heap_growth_frozen = 0;
  pthread_mutex_unlock(&fz_heap_lock);
}
uintptr_t fz_native_mem_heap_limit_bytes(void) {
  pthread_mutex_lock(&fz_heap_lock);
  size_t value = fz_heap_limit;
  pthread_mutex_unlock(&fz_heap_lock);
  return value;
}
uintptr_t fz_native_mem_heap_reserved_bytes(void) {
  pthread_mutex_lock(&fz_heap_lock);
  size_t value = fz_heap_reserved;
  pthread_mutex_unlock(&fz_heap_lock);
  return value;
}
uintptr_t fz_native_mem_heap_live_bytes(void) {
  pthread_mutex_lock(&fz_heap_lock);
  size_t value = fz_heap_live;
  pthread_mutex_unlock(&fz_heap_lock);
  return value;
}
uintptr_t fz_native_mem_heap_peak_live_bytes(void) {
  pthread_mutex_lock(&fz_heap_lock);
  size_t value = fz_heap_peak_live;
  pthread_mutex_unlock(&fz_heap_lock);
  return value;
}
uintptr_t fz_native_mem_heap_peak_reserved_bytes(void) {
  pthread_mutex_lock(&fz_heap_lock);
  size_t value = fz_heap_peak_reserved;
  pthread_mutex_unlock(&fz_heap_lock);
  return value;
}
#define malloc(bytes) fz_heap_malloc(bytes)
#define calloc(count, size) fz_heap_calloc(count, size)
#define realloc(pointer, bytes) fz_heap_realloc(pointer, bytes)
#define strdup(value) fz_heap_strdup(value)
#define free(pointer) fz_heap_free(pointer)
