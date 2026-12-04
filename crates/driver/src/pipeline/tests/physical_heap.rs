use super::*;

#[test]
fn physical_heap_reuses_storage_and_enforces_page_capacity() {
    let root = std::env::temp_dir().join(format!(
        "fzy-physical-heap-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let source = format!(
        r#"
{shim}
#include <assert.h>
static uint64_t random_state = 0x945834ab9017ULL;
static unsigned random_value(void) {{
    random_state ^= random_state << 13;
    random_state ^= random_state >> 7;
    random_state ^= random_state << 17;
    return (unsigned)random_state;
}}
static void* concurrent(void* arg) {{
    uintptr_t id = (uintptr_t)arg;
    for (int i = 0; i < 2000; i++) {{
        unsigned char* data = (unsigned char*)malloc(300 + id);
        memset(data, (int)id, 300 + id);
        for (unsigned j = 0; j < 300 + id; j++) if (data[j] != id) abort();
        free(data);
    }}
    return NULL;
}}
static void* concurrent_pools(void* arg) {{
    uintptr_t id = (uintptr_t)arg;
    for (int iteration = 0; iteration < 200; iteration++) {{
        int32_t arena = fz_native_mem_arena_open(2048);
        assert(arena > 0);
        int32_t generation = fz_native_mem_arena_generation(arena);
        for (int allocation = 0; allocation < 32; allocation++) {{
            int32_t offset = fz_native_mem_arena_alloc(arena, 32);
            assert(offset >= 0 && (offset % FZ_DEFAULT_ALLOCATION_ALIGNMENT) == 0);
            int32_t value = (int32_t)((id + (uintptr_t)allocation) & 255U);
            assert(fz_native_mem_arena_write_u8(arena, offset, 32, generation, 31, value) == 0);
            assert(fz_native_mem_arena_read_u8(arena, offset, 32, generation, 31) == value);
        }}
        assert(fz_native_mem_arena_reset(arena) == 0);
        assert(fz_native_mem_arena_read_u8(arena, 0, 32, generation, 0) == -1);
        assert(fz_native_mem_arena_alloc(arena, 32) == 0);
        assert(fz_native_mem_arena_close(arena) == 0);
    }}
    return NULL;
}}
int main(void) {{
    alarm(40);
    assert(fz_native_mem_heap_set_limit(8 * 1024 * 1024));
    assert(fz_native_mem_heap_reserve(8 * 1024 * 1024));
    size_t mapped = fz_native_mem_heap_reserved_bytes();
    assert(mapped <= 8 * 1024 * 1024 && mapped > 0);
    assert(!fz_native_mem_heap_set_limit(mapped - 1));
    fz_native_mem_heap_freeze_growth();
    void* slots[256] = {{0}};
    size_t sizes[256] = {{0}};
    unsigned char values[256] = {{0}};
    for (int iteration = 0; iteration < 30000; iteration++) {{
        unsigned slot = random_value() % 256;
        if (slots[slot]) {{
            for (size_t j = 0; j < sizes[slot]; j++) assert(((unsigned char*)slots[slot])[j] == values[slot]);
            if (random_value() & 1) {{
                size_t next = random_value() % 4096 + 1;
                unsigned char* replacement = (unsigned char*)realloc(slots[slot], next);
                for (size_t j = 0; j < sizes[slot] && j < next; j++) assert(replacement[j] == values[slot]);
                slots[slot] = replacement;
                sizes[slot] = next;
                memset(replacement, values[slot], next);
            }} else {{ free(slots[slot]); slots[slot] = NULL; }}
        }} else {{
            sizes[slot] = random_value() % 4096 + 1;
            values[slot] = (unsigned char)random_value();
            slots[slot] = calloc(sizes[slot], 1);
            assert((uintptr_t)slots[slot] % FZ_HEAP_ALIGNMENT == 0);
            for (size_t j = 0; j < sizes[slot]; j++) assert(((unsigned char*)slots[slot])[j] == 0);
            memset(slots[slot], values[slot], sizes[slot]);
        }}
        assert(fz_native_mem_heap_reserved_bytes() == mapped);
        assert(fz_native_mem_heap_live_bytes() <= mapped);
    }}
    for (int i = 0; i < 256; i++) free(slots[i]);
    pthread_t workers[8];
    for (uintptr_t i = 0; i < 8; i++) assert(pthread_create(&workers[i], NULL, concurrent, (void*)i) == 0);
    for (int i = 0; i < 8; i++) assert(pthread_join(workers[i], NULL) == 0);
    assert(fz_heap_allocations == 0);
    size_t before_pools = fz_native_mem_heap_live_bytes();
    int32_t region = fz_native_mem_region_open(17, 4096, 17);
    assert(region > 0);
    assert(fz_native_mem_region_capacity(region) == 4096);
    assert(fz_native_mem_region_started_ms(region) == 17);
    int32_t region_generation = fz_native_mem_region_generation(region);
    int32_t first = fz_native_mem_region_alloc(region, 17);
    int32_t second = fz_native_mem_region_alloc(region, 17);
    assert(first == 0 && second == 32);
    assert(fz_native_mem_region_write_u8(region, first, 17, region_generation, 16, 255) == 0);
    assert(fz_native_mem_region_read_u8(region, first, 17, region_generation, 16) == 255);
    assert(fz_native_mem_region_read_u8(region, first, 17, region_generation, 17) == -1);
    assert(fz_native_mem_region_alloc(region, 4096) == -1);
    assert(fz_native_mem_region_overflows(region) == 1);
    assert(fz_native_mem_arena_close(region) == -1);
    assert(fz_native_mem_region_close(region) == 0);
    assert(fz_native_mem_heap_live_bytes() == before_pools);
    for (uintptr_t i = 0; i < 8; i++) assert(pthread_create(&workers[i], NULL, concurrent_pools, (void*)i) == 0);
    for (int i = 0; i < 8; i++) assert(pthread_join(workers[i], NULL) == 0);
    assert(fz_native_mem_heap_live_bytes() == before_pools);
    assert(fz_heap_allocations == 0);
    fz_native_mem_freeze();
    assert(fz_native_mem_region_open(17, 64, 0) == 0);
    assert(fz_native_mem_arena_open(64) == 0);
    assert(fz_native_mem_heap_reserved_bytes() == mapped);
    assert(fz_native_mem_heap_peak_live_bytes() <= mapped);
    // Realloc/copy peak and allocation headers cannot bypass the physical cap.
    assert(fz_heap_try_malloc(mapped) == NULL);
    void* whole = fz_heap_try_malloc(mapped - fz_heap_region_header() - sizeof(fz_heap_block));
    assert(whole != NULL);
    assert(fz_heap_try_malloc(1) == NULL);
    free(whole);
    assert(fz_heap_allocations == 0);
    return 0;
}}
"#,
        shim = render_native_runtime_shim(&[], &[], &[], &[])
    );
    let input = root.join("heap.c");
    let binary = root.join("heap");
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new("cc")
        .arg(&input)
        .args(["-O2", "-pthread", "-lm", "-o"])
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    assert_eq!(run_native_exit(&binary), 0);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cross_backend_physical_heap_enforces_fzbounds_over_real_runtime_storage() {
    let root = std::env::temp_dir().join(format!(
        "fzy-physical-framework-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("fozzy.toml"), "[package]\nname=\"physical_heap\"\nversion=\"0.1.0\"\n[[target.bin]]\nname=\"physical_heap\"\npath=\"main.fzy\"\n[deps]\nfzbounds={}\n").unwrap();
    let path = root.join("main.fzy");
    let cases = [
        (include_str!("../../../../../tests/fixtures/physical_heap/main.fzy"), None),
        ("use core.mem; use fzbounds; fn main() -> i32 { let state = fzbounds.runtime.make(fzbounds.budget.production_budget(), fzbounds.runtime.mode_strict()); return str.len(str.repeat(\"x\", 134217728)) }", Some("FZY managed heap exhausted")),
        ("use core.mem; use fzbounds; fn main() -> i32 { let state = fzbounds.runtime.make(fzbounds.model.budget_record(1024, 1, 1, 1, 1, 1, 1, 1, 1, 1), fzbounds.runtime.mode_strict()); return state.physical_enforced }", Some("FZY physical heap limit cannot cover")),
    ];
    for (source, failure) in cases {
        std::fs::write(&path, source).unwrap();
        let profiles: &[BuildProfile] = if failure.is_none() {
            &[BuildProfile::Dev, BuildProfile::Release]
        } else {
            &[BuildProfile::Dev]
        };
        for profile in profiles {
            for backend in ["cranelift", "llvm"] {
                let compiled = compile_file_with_backend(&root, *profile, Some(backend)).unwrap();
                assert_eq!(compiled.status, "ok", "{profile:?}/{backend}: {compiled:?}");
                let output = run_native_output(compiled.output.as_deref().unwrap());
                if let Some(expected) = failure {
                    assert!(!output.status.success());
                    assert!(
                        String::from_utf8_lossy(&output.stderr).contains(expected),
                        "{profile:?}/{backend}: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                } else {
                    assert!(
                        output.status.success(),
                        "{profile:?}/{backend}: {:?} {}",
                        output.status,
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
            }
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn native_collection_snapshots_survive_concurrent_table_relocation() {
    let root = std::env::temp_dir().join(format!(
        "fzy-collection-relocation-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let source = format!(
        r#"
#include <pthread.h>
static int observed_mutex_lock(pthread_mutex_t* mutex);
#define pthread_mutex_lock observed_mutex_lock
{shim}
#undef pthread_mutex_lock
#include <assert.h>
static pthread_mutex_t gate_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate_cond = PTHREAD_COND_INITIALIZER;
static int waiting_for_map = 0;
static _Thread_local int observe_map_lock = 0;
static int observed_mutex_lock(pthread_mutex_t* mutex) {{
  if (observe_map_lock && mutex == &fz_map_lock) {{
    observe_map_lock = 0;
    pthread_mutex_lock(&gate_lock);
    waiting_for_map = 1;
    pthread_cond_signal(&gate_cond);
    pthread_mutex_unlock(&gate_lock);
  }}
  return pthread_mutex_lock(mutex);
}}
static int32_t map_handle = 0;
static int32_t keys_handle = 0;
static void* snapshot(void* ignored) {{
  (void)ignored;
  observe_map_lock = 1;
  keys_handle = fz_runtime_map_keys(map_handle);
  return NULL;
}}
static void* json_writer(void* ignored) {{
  (void)ignored;
  int32_t value = fz_intern_slice("123", 3);
  for (int i = 0; i < 2000; i++) assert(fz_json_value_alloc(value) > 0);
  return NULL;
}}
int main(void) {{
  alarm(30);
  map_handle = fz_runtime_map_new();
  int32_t key = fz_intern_slice("stable-key", 10);
  int32_t value = fz_intern_slice("stable-value", 12);
  assert(fz_runtime_map_set(map_handle, key, value) == 0);
  assert(fz_runtime_list_new() > 0);
  pthread_mutex_lock(&fz_map_lock);
  pthread_t worker;
  assert(pthread_create(&worker, NULL, snapshot, NULL) == 0);
  pthread_mutex_lock(&gate_lock);
  while (!waiting_for_map) pthread_cond_wait(&gate_cond, &gate_lock);
  pthread_mutex_unlock(&gate_lock);
  // Force another actor to move the table while map.keys waits for its map.
  int32_t previous_capacity = fz_list_capacity;
  while (fz_list_capacity == previous_capacity) assert(fz_runtime_list_new() > 0);
  pthread_mutex_unlock(&fz_map_lock);
  assert(pthread_join(worker, NULL) == 0);
  assert(fz_runtime_list_len(keys_handle) == 1);
  assert(strcmp(fz_lookup_string(fz_runtime_list_get(keys_handle, 0)), "stable-key") == 0);
  int32_t stable_json = fz_json_value_alloc(value);
  assert(pthread_create(&worker, NULL, json_writer, NULL) == 0);
  for (int i = 0; i < 10000; i++) {{
    assert(fz_json_value_get_id(stable_json) == value);
    assert(fz_json_value_get_id(-1) == 0);
    assert(fz_json_value_get_id(INT32_MAX) == 0);
  }}
  assert(pthread_join(worker, NULL) == 0);
  return 0;
}}
"#,
        shim = render_native_runtime_shim(&[], &[], &[], &[])
    );
    let input = root.join("snapshot.c");
    let binary = root.join("snapshot");
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new("cc")
        .arg(&input)
        .args(["-O2", "-pthread", "-lm", "-o"])
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    assert_eq!(run_native_exit(&binary), 0);
    std::fs::remove_dir_all(root).unwrap();
}
