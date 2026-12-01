
#include <sys/mman.h>
#include <stddef.h>

typedef struct fz_heap_region fz_heap_region;
typedef struct fz_heap_block {
  size_t span;
  size_t requested;
  struct fz_heap_block* previous;
  struct fz_heap_block* next_free;
  struct fz_heap_block* previous_free;
  fz_heap_region* region;
  uint64_t magic;
  uintptr_t available;
} fz_heap_block;
struct fz_heap_region {
  fz_heap_region* next;
  size_t mapped;
};
#define FZ_HEAP_LIVE_MAGIC UINT64_C(0xf2a110ca710a11ec)
#define FZ_HEAP_FREE_MAGIC UINT64_C(0xf2feeeb10c000001)
_Static_assert(sizeof(fz_heap_block) % FZ_HEAP_ALIGNMENT == 0, "heap header alignment");
static pthread_mutex_t fz_heap_lock = PTHREAD_MUTEX_INITIALIZER;
static fz_heap_region* fz_heap_regions = NULL;
static fz_heap_block* fz_heap_bins[sizeof(size_t) * CHAR_BIT];
static size_t fz_heap_limit = SIZE_MAX;
static size_t fz_heap_reserved = 0;
static size_t fz_heap_live = 0;
static size_t fz_heap_peak_live = 0;
static size_t fz_heap_peak_reserved = 0;
static size_t fz_heap_allocations = 0;
static int fz_heap_growth_frozen = 0;
static size_t fz_heap_page_size = 0;

static size_t fz_heap_region_header(void) {
  return (sizeof(fz_heap_region) + FZ_HEAP_ALIGNMENT - 1) & ~(size_t)(FZ_HEAP_ALIGNMENT - 1);
}
static unsigned fz_heap_bin(size_t size) {
  unsigned bin = 0;
  while (size >>= 1) bin++;
  return bin;
}
static void fz_heap_insert(fz_heap_block* block) {
  unsigned bin = fz_heap_bin(block->span);
  block->available = 1;
  block->magic = FZ_HEAP_FREE_MAGIC;
  block->previous_free = NULL;
  block->next_free = fz_heap_bins[bin];
  if (block->next_free) block->next_free->previous_free = block;
  fz_heap_bins[bin] = block;
}
static void fz_heap_remove(fz_heap_block* block) {
  if (block->previous_free) block->previous_free->next_free = block->next_free;
  else fz_heap_bins[fz_heap_bin(block->span)] = block->next_free;
  if (block->next_free) block->next_free->previous_free = block->previous_free;
  block->next_free = block->previous_free = NULL;
}
static fz_heap_block* fz_heap_next(fz_heap_block* block) {
  uintptr_t next = (uintptr_t)block + block->span;
  uintptr_t end = (uintptr_t)block->region + block->region->mapped;
  return next < end ? (fz_heap_block*)next : NULL;
}
static size_t fz_heap_pages(void) {
  if (!fz_heap_page_size) {
    long value = sysconf(_SC_PAGESIZE);
    if (value <= 0 || ((size_t)value & ((size_t)value - 1))) abort();
    fz_heap_page_size = (size_t)value;
  }
  return fz_heap_page_size;
}
static int fz_heap_map(size_t bytes) {
  if (fz_heap_growth_frozen || bytes > fz_heap_limit - fz_heap_reserved) return 0;
  void* memory = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (memory == MAP_FAILED) return 0;
  // Commit pages before exposing storage: freeze cannot defer first-touch work.
  volatile unsigned char* pages = (volatile unsigned char*)memory;
  for (size_t offset = 0; offset < bytes; offset += fz_heap_pages()) pages[offset] = 0;
  fz_heap_region* region = (fz_heap_region*)memory;
  region->next = fz_heap_regions;
  region->mapped = bytes;
  fz_heap_regions = region;
  fz_heap_reserved += bytes;
  if (fz_heap_reserved > fz_heap_peak_reserved) fz_heap_peak_reserved = fz_heap_reserved;
  fz_heap_live += fz_heap_region_header();
  if (fz_heap_live > fz_heap_peak_live) fz_heap_peak_live = fz_heap_live;
  fz_heap_block* block = (fz_heap_block*)((char*)memory + fz_heap_region_header());
  memset(block, 0, sizeof(*block));
  block->span = bytes - fz_heap_region_header();
  block->region = region;
  fz_heap_insert(block);
  return 1;
}
static int fz_heap_grow(size_t span) {
  size_t page = fz_heap_pages();
  if (span > SIZE_MAX - fz_heap_region_header() - (page - 1)) return 0;
  size_t minimum = (span + fz_heap_region_header() + page - 1) & ~(page - 1);
  size_t available = (fz_heap_limit - fz_heap_reserved) & ~(page - 1);
  if (minimum > available) return 0;
  size_t wanted = minimum < 256 * 1024 ? 256 * 1024 : minimum;
  if (wanted > available) wanted = available;
  return fz_heap_map(wanted);
}
static void* fz_heap_allocate_locked(size_t requested) {
  size_t payload = requested ? requested : 1;
  if (payload > SIZE_MAX - sizeof(fz_heap_block) - (FZ_HEAP_ALIGNMENT - 1)) return NULL;
  size_t span = (payload + sizeof(fz_heap_block) + FZ_HEAP_ALIGNMENT - 1) & ~(size_t)(FZ_HEAP_ALIGNMENT - 1);
  fz_heap_block* chosen = NULL;
  for (int attempt = 0; attempt < 2 && !chosen; attempt++) {
    for (unsigned bin = fz_heap_bin(span); bin < sizeof(size_t) * CHAR_BIT; bin++) {
      for (fz_heap_block* block = fz_heap_bins[bin]; block; block = block->next_free) {
        if (block->span >= span) { chosen = block; break; }
      }
      if (chosen) break;
    }
    if (!chosen && (attempt || !fz_heap_grow(span))) return NULL;
  }
  if (!chosen) return NULL;
  fz_heap_remove(chosen);
  size_t remainder = chosen->span - span;
  if (remainder >= sizeof(fz_heap_block) + FZ_HEAP_ALIGNMENT) {
    chosen->span = span;
    fz_heap_block* split = (fz_heap_block*)((char*)chosen + span);
    memset(split, 0, sizeof(*split));
    split->span = remainder;
    split->previous = chosen;
    split->region = chosen->region;
    fz_heap_block* next = fz_heap_next(split);
    if (next) next->previous = split;
    fz_heap_insert(split);
  }
  chosen->available = 0;
  chosen->magic = FZ_HEAP_LIVE_MAGIC;
  chosen->requested = requested;
  fz_heap_live += chosen->span;
  if (fz_heap_live > fz_heap_peak_live) fz_heap_peak_live = fz_heap_live;
  fz_heap_allocations++;
  return (void*)(chosen + 1);
}
static fz_heap_region* fz_heap_find_region(const void* pointer) {
  uintptr_t address = (uintptr_t)pointer;
  for (fz_heap_region* region = fz_heap_regions; region; region = region->next) {
    uintptr_t begin = (uintptr_t)region;
    if (address >= begin && address - begin < region->mapped) return region;
  }
  return NULL;
}
static fz_heap_block* fz_heap_checked_block(void* pointer, fz_heap_region* region) {
  uintptr_t address = (uintptr_t)pointer;
  if (address % FZ_HEAP_ALIGNMENT || address < (uintptr_t)region + fz_heap_region_header() + sizeof(fz_heap_block)) abort();
  fz_heap_block* block = (fz_heap_block*)pointer - 1;
  if (block->magic != FZ_HEAP_LIVE_MAGIC || block->available || block->region != region ||
      block->span < sizeof(*block) || block->span > region->mapped ||
      (uintptr_t)block - (uintptr_t)region > region->mapped - block->span) abort();
  return block;
}
static void fz_heap_release_locked(fz_heap_block* block) {
  fz_heap_live -= block->span;
  fz_heap_allocations--;
  fz_heap_block* next = fz_heap_next(block);
  if (next && next->available) {
    fz_heap_remove(next);
    block->span += next->span;
    next->magic = 0;
  }
  fz_heap_block* previous = block->previous;
  if (previous && previous->available) {
    fz_heap_remove(previous);
    previous->span += block->span;
    block->magic = 0;
    block = previous;
  }
  next = fz_heap_next(block);
  if (next) next->previous = block;
  fz_heap_insert(block);
}
static void* fz_heap_try_malloc(size_t bytes) {
  pthread_mutex_lock(&fz_heap_lock);
  void* result = fz_heap_allocate_locked(bytes);
  pthread_mutex_unlock(&fz_heap_lock);
  if (!result) errno = ENOMEM;
  return result;
}
static void fz_heap_exhausted(void) {
  static const char message[] = "FZY managed heap exhausted: physical limit or frozen growth\n";
  (void)write(STDERR_FILENO, message, sizeof(message) - 1);
  abort();
}
static void* fz_heap_malloc(size_t bytes) {
  void* result = fz_heap_try_malloc(bytes);
  if (!result) fz_heap_exhausted();
  return result;
}
static void fz_heap_free(void* pointer) {
  if (!pointer) return;
  pthread_mutex_lock(&fz_heap_lock);
  fz_heap_region* region = fz_heap_find_region(pointer);
  if (region) fz_heap_release_locked(fz_heap_checked_block(pointer, region));
  pthread_mutex_unlock(&fz_heap_lock);
  // Foreign providers retain their allocator/deallocator contract.
  if (!region) free(pointer);
}
static void* fz_heap_calloc(size_t count, size_t size) {
  if (size && count > SIZE_MAX / size) fz_heap_exhausted();
  size_t bytes = count * size;
  void* result = fz_heap_malloc(bytes);
  memset(result, 0, bytes);
  return result;
}
static void* fz_heap_realloc(void* pointer, size_t bytes) {
  if (!pointer) return fz_heap_malloc(bytes);
  if (!bytes) { fz_heap_free(pointer); return NULL; }
  pthread_mutex_lock(&fz_heap_lock);
  fz_heap_region* region = fz_heap_find_region(pointer);
  if (!region) {
    pthread_mutex_unlock(&fz_heap_lock);
    void* result = realloc(pointer, bytes);
    if (!result) fz_heap_exhausted();
    return result;
  }
  fz_heap_block* old = fz_heap_checked_block(pointer, region);
  if (bytes <= old->span - sizeof(*old)) {
    old->requested = bytes;
    pthread_mutex_unlock(&fz_heap_lock);
    return pointer;
  }
  void* result = fz_heap_allocate_locked(bytes);
  if (result) {
    memcpy(result, pointer, old->requested);
    fz_heap_release_locked(old);
  }
  pthread_mutex_unlock(&fz_heap_lock);
  if (!result) fz_heap_exhausted();
  return result;
}
static char* fz_heap_strdup(const char* value) {
  size_t length = strlen(value);
  if (length == SIZE_MAX) fz_heap_exhausted();
  char* result = (char*)fz_heap_malloc(length + 1);
  memcpy(result, value, length + 1);
  return result;
}
