pub(super) fn section() -> &'static str {
    r#"
static void fz_numeric_vec_reset(fz_numeric_vec_state* vec) {
  if (vec == NULL) {
    return;
  }
  free(vec->items);
  memset(vec, 0, sizeof(*vec));
}

static int32_t fz_numeric_vec_alloc(void) {
  if (fz_numeric_vec_capacity == 0) {
    fz_numeric_vecs = (fz_numeric_vec_state*)calloc(
        (size_t)FZ_INITIAL_NUMERIC_VEC_CAPACITY, sizeof(fz_numeric_vec_state));
    if (fz_numeric_vecs == NULL) {
      return -1;
    }
    fz_numeric_vec_capacity = FZ_INITIAL_NUMERIC_VEC_CAPACITY;
  }
  for (int32_t i = 0; i < fz_numeric_vec_capacity; i++) {
    if (!fz_numeric_vecs[i].in_use) {
      fz_numeric_vec_reset(&fz_numeric_vecs[i]);
      fz_numeric_vecs[i].in_use = 1;
      return i + 1;
    }
  }
  int32_t next_capacity = fz_numeric_vec_capacity;
  if (next_capacity < FZ_INITIAL_NUMERIC_VEC_CAPACITY) {
    next_capacity = FZ_INITIAL_NUMERIC_VEC_CAPACITY;
  }
  if (next_capacity > INT32_MAX / 2) {
    return -1;
  }
  next_capacity *= 2;
  size_t old_capacity = (size_t)fz_numeric_vec_capacity;
  size_t new_capacity = (size_t)next_capacity;
  fz_numeric_vec_state* next = (fz_numeric_vec_state*)realloc(
      fz_numeric_vecs, new_capacity * sizeof(fz_numeric_vec_state));
  if (next == NULL) {
    return -1;
  }
  memset(next + old_capacity, 0, (new_capacity - old_capacity) * sizeof(fz_numeric_vec_state));
  fz_numeric_vecs = next;
  fz_numeric_vec_capacity = next_capacity;
  fz_numeric_vecs[old_capacity].in_use = 1;
  return (int32_t)old_capacity + 1;
}

static fz_numeric_vec_state* fz_numeric_vec_get(uintptr_t handle) {
  if (handle == 0 || handle > (uintptr_t)fz_numeric_vec_capacity || fz_numeric_vecs == NULL) {
    return NULL;
  }
  fz_numeric_vec_state* vec = &fz_numeric_vecs[(size_t)handle - 1];
  return vec->in_use ? vec : NULL;
}

static int fz_numeric_vec_reserve(fz_numeric_vec_state* vec, int32_t need) {
  if (vec == NULL || need < 0) {
    return -1;
  }
  if (need <= vec->cap) {
    return 0;
  }
  int32_t next_cap = vec->cap <= 0 ? 16 : vec->cap;
  while (next_cap < need) {
    if (next_cap > (INT32_MAX / 2)) {
      next_cap = need;
      break;
    }
    next_cap *= 2;
  }
  size_t bytes = (size_t)next_cap * sizeof(uint32_t);
  uint32_t* next_items = (uint32_t*)realloc(vec->items, bytes);
  if (next_items == NULL) {
    return -1;
  }
  vec->items = next_items;
  vec->cap = next_cap;
  return 0;
}

static int fz_numeric_vec_push_bits32(fz_numeric_vec_state* vec, uint32_t bits) {
  if (vec == NULL) {
    return -1;
  }
  if (fz_numeric_vec_reserve(vec, vec->count + 1) != 0) {
    return -1;
  }
  vec->items[vec->count++] = bits;
  return 0;
}

int32_t fz_native_vec_len(uintptr_t handle) {
  pthread_mutex_lock(&fz_collections_lock);
  fz_numeric_vec_state* vec = fz_numeric_vec_get(handle);
  int32_t len = vec == NULL ? 0 : vec->count;
  pthread_mutex_unlock(&fz_collections_lock);
  return len;
}

int32_t fz_native_vec_get_i32(uintptr_t handle, int32_t index) {
  pthread_mutex_lock(&fz_collections_lock);
  fz_numeric_vec_state* vec = fz_numeric_vec_get(handle);
  if (vec == NULL || vec->element_kind != 2 || index < 0 || index >= vec->count) {
    pthread_mutex_unlock(&fz_collections_lock);
    return 0;
  }
  int32_t value = 0;
  uint32_t bits = vec->items[index];
  memcpy(&value, &bits, sizeof(value));
  pthread_mutex_unlock(&fz_collections_lock);
  return value;
}

int32_t fz_native_vec_get_u32(uintptr_t handle, int32_t index) {
  pthread_mutex_lock(&fz_collections_lock);
  fz_numeric_vec_state* vec = fz_numeric_vec_get(handle);
  if (vec == NULL || vec->element_kind != 3 || index < 0 || index >= vec->count) {
    pthread_mutex_unlock(&fz_collections_lock);
    return 0;
  }
  int32_t value = (int32_t)vec->items[index];
  pthread_mutex_unlock(&fz_collections_lock);
  return value;
}

float fz_native_vec_get_f32(uintptr_t handle, int32_t index) {
  pthread_mutex_lock(&fz_collections_lock);
  fz_numeric_vec_state* vec = fz_numeric_vec_get(handle);
  if (vec == NULL || vec->element_kind != 1 || index < 0 || index >= vec->count) {
    pthread_mutex_unlock(&fz_collections_lock);
    return 0.0f;
  }
  float value = 0.0f;
  uint32_t bits = vec->items[index];
  memcpy(&value, &bits, sizeof(value));
  pthread_mutex_unlock(&fz_collections_lock);
  return value;
}

static int fz_aggregate_frame_track(fz_aggregate_frame* frame, uint64_t handle) {
  if (frame == NULL || handle == 0) {
    return 0;
  }
  if (frame->count == frame->capacity) {
    size_t next_capacity = frame->capacity == 0 ? 8 : frame->capacity * 2;
    if (next_capacity < frame->capacity || next_capacity > SIZE_MAX / sizeof(uint64_t)) {
      return -1;
    }
    uint64_t* next = (uint64_t*)realloc(
        frame->handles, next_capacity * sizeof(uint64_t));
    if (next == NULL) {
      return -1;
    }
    frame->handles = next;
    frame->capacity = next_capacity;
  }
  frame->handles[frame->count++] = handle;
  return 0;
}

static int fz_aggregate_frame_track_preserved(
    fz_aggregate_frame* frame, uint64_t handle) {
  if (frame == NULL || handle == 0) {
    return 0;
  }
  if (frame->preserved_count == frame->preserved_capacity) {
    size_t next_capacity =
        frame->preserved_capacity == 0 ? 8 : frame->preserved_capacity * 2;
    if (next_capacity < frame->preserved_capacity ||
        next_capacity > SIZE_MAX / sizeof(uint64_t)) {
      return -1;
    }
    uint64_t* next = (uint64_t*)realloc(
        frame->preserved_handles, next_capacity * sizeof(uint64_t));
    if (next == NULL) {
      return -1;
    }
    frame->preserved_handles = next;
    frame->preserved_capacity = next_capacity;
  }
  frame->preserved_handles[frame->preserved_count++] = handle;
  return 0;
}

static int fz_aggregate_retain_locked(uint64_t handle) {
  fz_aggregate_state* aggregate = fz_aggregate_get(handle);
  if (aggregate == NULL || aggregate->ref_count == UINT32_MAX) {
    return -1;
  }
  aggregate->ref_count++;
  return 0;
}

static _Noreturn void fz_aggregate_invariant_failed(const char* operation) {
  static const char prefix[] = "FZY aggregate ownership invariant failed in ";
  (void)write(STDERR_FILENO, prefix, sizeof(prefix) - 1);
  if (operation != NULL) {
    (void)write(STDERR_FILENO, operation, strlen(operation));
  }
  (void)write(STDERR_FILENO, "\n", 1);
  abort();
}

static int fz_aggregate_release_locked(uint64_t handle) {
  fz_aggregate_state* aggregate = fz_aggregate_get(handle);
  if (aggregate == NULL || aggregate->ref_count == 0) {
    return -1;
  }
  aggregate->ref_count--;
  if (aggregate->ref_count != 0) {
    return 0;
  }

  uint64_t pending = handle;
  while (pending != 0) {
    fz_aggregate_state* current = fz_aggregate_get(pending);
    if (current == NULL || current->ref_count != 0) {
      return -1;
    }
    pending = current->release_next;
    uint64_t* items = current->items;
    uint8_t* item_kinds = current->item_kinds;
    int32_t count = current->count;
    for (int32_t index = 0; index < count; index++) {
      if (item_kinds == NULL || item_kinds[index] == 0 || items[index] == 0) {
        continue;
      }
      fz_aggregate_state* child = fz_aggregate_get(items[index]);
      if (child == NULL || child->ref_count == 0) {
        continue;
      }
      child->ref_count--;
      if (child->ref_count == 0) {
        child->release_next = pending;
        pending = items[index];
      }
    }
    memset(current, 0, sizeof(*current));
    free(item_kinds);
    free(items);
  }
  return 0;
}

void fz_native_agg_frame_begin(void) {
  fz_aggregate_frame* frame = (fz_aggregate_frame*)calloc(1, sizeof(*frame));
  frame->parent = fz_aggregate_current_frame;
  fz_aggregate_current_frame = frame;
}

int32_t fz_native_agg_frame_preserve(uint64_t handle) {
  fz_aggregate_frame* frame = fz_aggregate_current_frame;
  if (frame == NULL || handle == 0) {
    return 0;
  }
  pthread_mutex_lock(&fz_aggregate_lock);
  int retained = fz_aggregate_retain_locked(handle) == 0;
  pthread_mutex_unlock(&fz_aggregate_lock);
  if (!retained) {
    fz_aggregate_invariant_failed("frame preserve");
  }
  if (fz_aggregate_frame_track_preserved(frame, handle) != 0) {
    pthread_mutex_lock(&fz_aggregate_lock);
    (void)fz_aggregate_release_locked(handle);
    pthread_mutex_unlock(&fz_aggregate_lock);
    fz_heap_exhausted();
  }
  return 0;
}

void fz_native_agg_frame_sweep(void) {
  fz_aggregate_frame* frame = fz_aggregate_current_frame;
  if (frame == NULL) {
    return;
  }
  pthread_mutex_lock(&fz_aggregate_lock);
  for (size_t index = 0; index < frame->count; index++) {
    (void)fz_aggregate_release_locked(frame->handles[index]);
  }
  pthread_mutex_unlock(&fz_aggregate_lock);

  uint64_t* released_handles = frame->handles;
  size_t released_capacity = frame->capacity;
  frame->handles = frame->preserved_handles;
  frame->count = frame->preserved_count;
  frame->capacity = frame->preserved_capacity;
  frame->preserved_handles = released_handles;
  frame->preserved_count = 0;
  frame->preserved_capacity = released_capacity;
}

void fz_native_agg_frame_end(uint64_t returned_handle) {
  fz_aggregate_frame* frame = fz_aggregate_current_frame;
  if (frame == NULL) {
    return;
  }
  fz_aggregate_frame* parent = frame->parent;
  fz_aggregate_current_frame = parent;

  int retained = 0;
  pthread_mutex_lock(&fz_aggregate_lock);
  if (returned_handle != 0) {
    if (fz_aggregate_retain_locked(returned_handle) != 0) {
      pthread_mutex_unlock(&fz_aggregate_lock);
      fz_aggregate_invariant_failed("frame return transfer");
    }
    retained = 1;
  }
  for (size_t index = 0; index < frame->count; index++) {
    (void)fz_aggregate_release_locked(frame->handles[index]);
  }
  pthread_mutex_unlock(&fz_aggregate_lock);

  if (retained && parent != NULL) {
    if (fz_aggregate_frame_track(parent, returned_handle) != 0) {
      pthread_mutex_lock(&fz_aggregate_lock);
      (void)fz_aggregate_release_locked(returned_handle);
      pthread_mutex_unlock(&fz_aggregate_lock);
      fz_heap_exhausted();
    }
  }
  free(frame->handles);
  free(frame->preserved_handles);
  free(frame);
}

uint64_t fz_native_agg_new(int32_t tag, int32_t count) {
  if (count < 0 || count > FZ_MAX_AGGREGATE_ITEMS) {
    return 0;
  }
  pthread_mutex_lock(&fz_aggregate_lock);
  int32_t handle = fz_aggregate_alloc();
  if (handle > 0) {
    fz_aggregate_state* aggregate = &fz_aggregates[handle - 1];
    if (count > 0) {
      aggregate->items = (uint64_t*)calloc((size_t)count, sizeof(uint64_t));
      aggregate->item_kinds = (uint8_t*)calloc((size_t)count, sizeof(uint8_t));
      if (aggregate->items == NULL || aggregate->item_kinds == NULL) {
        free(aggregate->items);
        free(aggregate->item_kinds);
        memset(aggregate, 0, sizeof(*aggregate));
        handle = -1;
      }
    }
    if (handle > 0) {
      aggregate->ref_count = 1;
      aggregate->tag = tag;
      aggregate->count = count;
    }
  }
  pthread_mutex_unlock(&fz_aggregate_lock);
  if (handle > 0 && fz_aggregate_frame_track(
                        fz_aggregate_current_frame, (uint64_t)handle) != 0) {
    pthread_mutex_lock(&fz_aggregate_lock);
    (void)fz_aggregate_release_locked((uint64_t)handle);
    pthread_mutex_unlock(&fz_aggregate_lock);
    return 0;
  }
  return handle > 0 ? (uint64_t)handle : 0;
}

int32_t fz_native_agg_set_i64(uint64_t handle, int32_t index, uint64_t value) {
  pthread_mutex_lock(&fz_aggregate_lock);
  fz_aggregate_state* aggregate = fz_aggregate_get(handle);
  if (aggregate == NULL || index < 0 || index >= aggregate->count) {
    pthread_mutex_unlock(&fz_aggregate_lock);
    return -1;
  }
  if (aggregate->item_kinds[index] != 0 && aggregate->items[index] != 0) {
    (void)fz_aggregate_release_locked(aggregate->items[index]);
  }
  aggregate->items[index] = value;
  aggregate->item_kinds[index] = 0;
  pthread_mutex_unlock(&fz_aggregate_lock);
  return 0;
}

int32_t fz_native_agg_set_agg(uint64_t handle, int32_t index, uint64_t value) {
  pthread_mutex_lock(&fz_aggregate_lock);
  fz_aggregate_state* aggregate = fz_aggregate_get(handle);
  if (aggregate == NULL || index < 0 || index >= aggregate->count ||
      (value != 0 && fz_aggregate_retain_locked(value) != 0)) {
    pthread_mutex_unlock(&fz_aggregate_lock);
    return -1;
  }
  if (aggregate->item_kinds[index] != 0 && aggregate->items[index] != 0) {
    (void)fz_aggregate_release_locked(aggregate->items[index]);
  }
  aggregate->items[index] = value;
  aggregate->item_kinds[index] = 1;
  pthread_mutex_unlock(&fz_aggregate_lock);
  return 0;
}

uint64_t fz_native_agg_get_i64(uint64_t handle, int32_t index) {
  pthread_mutex_lock(&fz_aggregate_lock);
  fz_aggregate_state* aggregate = fz_aggregate_get(handle);
  if (aggregate == NULL || index < 0 || index >= aggregate->count) {
    pthread_mutex_unlock(&fz_aggregate_lock);
    return 0;
  }
  uint64_t value = aggregate->items[index];
  pthread_mutex_unlock(&fz_aggregate_lock);
  return value;
}

int32_t fz_native_agg_drop(uint64_t handle) {
  pthread_mutex_lock(&fz_aggregate_lock);
  int32_t result = fz_aggregate_release_locked(handle);
  pthread_mutex_unlock(&fz_aggregate_lock);
  return result;
}

int32_t fz_native_agg_live_count(void) {
  pthread_mutex_lock(&fz_aggregate_lock);
  int32_t count = 0;
  for (int32_t index = 0; index < fz_aggregate_capacity; index++) {
    if (fz_aggregates[index].in_use) {
      count++;
    }
  }
  pthread_mutex_unlock(&fz_aggregate_lock);
  return count;
}

int32_t fz_native_agg_tag(uint64_t handle) {
  pthread_mutex_lock(&fz_aggregate_lock);
  fz_aggregate_state* aggregate = fz_aggregate_get(handle);
  int32_t tag = aggregate == NULL ? 0 : aggregate->tag;
  pthread_mutex_unlock(&fz_aggregate_lock);
  return tag;
}

"#
}
