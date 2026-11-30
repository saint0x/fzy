pub(super) fn section() -> &'static str {
    r#"
int32_t fz_native_spawn(int32_t task_ref) {
  return fz_native_spawn_impl(task_ref, 0, 0);
}

int32_t fz_native_spawn_ctx(int32_t task_ref, int32_t context_id) {
  return fz_native_spawn_impl(task_ref, context_id, 0);
}

static int fz_task_join_owned(int32_t handle, int32_t* result_out) {
  pthread_t thread;
  pthread_mutex_lock(&fz_spawn_lock);
  fz_spawn_state* state = fz_spawn_state_by_handle_locked(handle);
  if (state == NULL || !state->in_use) {
    pthread_mutex_unlock(&fz_spawn_lock);
    return -1;
  }
  if (state->detached) {
    pthread_mutex_unlock(&fz_spawn_lock);
    return -2;
  }
  if (state->joined || pthread_equal(state->thread, pthread_self())) {
    pthread_mutex_unlock(&fz_spawn_lock);
    return -3;
  }
  state->joined = 1;
  thread = state->thread;
  pthread_mutex_unlock(&fz_spawn_lock);

  int join_error = pthread_join(thread, NULL);

  pthread_mutex_lock(&fz_spawn_lock);
  state = fz_spawn_state_by_handle_locked(handle);
  if (state == NULL || !state->in_use) {
    pthread_mutex_unlock(&fz_spawn_lock);
    return -1;
  }
  if (join_error != 0) {
    state->joined = 0;
    pthread_mutex_unlock(&fz_spawn_lock);
    return -3;
  }
  int32_t result = state->result;
  memset(state, 0, sizeof(*state));
  pthread_mutex_unlock(&fz_spawn_lock);
  *result_out = result;
  return 0;
}

int32_t fz_native_join(int32_t handle) {
  int32_t result = 0;
  int status = fz_task_join_owned(handle, &result);
  return status == 0 ? result : status;
}

int32_t fz_native_detach(int32_t handle) {
  pthread_mutex_lock(&fz_spawn_lock);
  fz_spawn_state* state = fz_spawn_state_by_handle_locked(handle);
  if (state == NULL || !state->in_use) {
    pthread_mutex_unlock(&fz_spawn_lock);
    return -1;
  }
  if (state->detached) {
    pthread_mutex_unlock(&fz_spawn_lock);
    return 0;
  }
  if (state->joined || pthread_detach(state->thread) != 0) {
    pthread_mutex_unlock(&fz_spawn_lock);
    return -3;
  }
  // A finished joinable pthread still owns OS resources until detach/join.
  // Detach before releasing its slot, even when its entry has already returned.
  state->detached = 1;
  if (state->finished) memset(state, 0, sizeof(*state));
  pthread_mutex_unlock(&fz_spawn_lock);
  return 0;
}

int32_t fz_native_cancel_task(int32_t handle) {
  pthread_mutex_lock(&fz_spawn_lock);
  fz_spawn_state* state = fz_spawn_state_by_handle_locked(handle);
  if (state == NULL || !state->in_use) {
    pthread_mutex_unlock(&fz_spawn_lock);
    return -1;
  }
  if (state->joined) {
    pthread_mutex_unlock(&fz_spawn_lock);
    return -3;
  }
  state->cancelled = 1;
  if (state->detached || pthread_equal(state->thread, pthread_self())) {
    pthread_mutex_unlock(&fz_spawn_lock);
    return 0;
  }
  state->joined = 1;
  pthread_t thread = state->thread;
  pthread_mutex_unlock(&fz_spawn_lock);
  int join_error = pthread_join(thread, NULL);
  pthread_mutex_lock(&fz_spawn_lock);
  state = fz_spawn_state_by_handle_locked(handle);
  if (state != NULL) {
    if (join_error == 0) memset(state, 0, sizeof(*state));
    else state->joined = 0;
  }
  pthread_mutex_unlock(&fz_spawn_lock);
  return join_error == 0 ? 0 : -3;
}

int32_t fz_native_task_result(int32_t handle) {
  pthread_mutex_lock(&fz_spawn_lock);
  fz_spawn_state* state = fz_spawn_state_by_handle_locked(handle);
  if (state == NULL || !state->in_use) {
    pthread_mutex_unlock(&fz_spawn_lock);
    return -1;
  }
  int32_t result = state->finished ? state->result : -2;
  pthread_mutex_unlock(&fz_spawn_lock);
  return result;
}

int32_t fz_native_task_context_id(void) {
  return fz_tls_task_context;
}

int32_t fz_native_task_group_begin(void) {
  pthread_mutex_lock(&fz_spawn_lock);
  fz_task_group_state* group = fz_task_group_alloc_locked();
  if (group == NULL || fz_next_task_group_id == INT32_MAX) {
    pthread_mutex_unlock(&fz_spawn_lock);
    return -1;
  }
  memset(group, 0, sizeof(*group));
  group->in_use = 1;
  group->id = fz_next_task_group_id++;
  int32_t group_id = group->id;
  pthread_mutex_unlock(&fz_spawn_lock);
  return group_id;
}

int32_t fz_native_task_group_spawn(int32_t group_id, int32_t task_ref) {
  return fz_native_spawn_impl(task_ref, 0, group_id);
}

int32_t fz_native_task_group_spawn_n(int32_t group_id, int32_t task_ref, int32_t n) {
  if (n <= 0) {
    return 0;
  }
  for (int32_t i = 0; i < n; i++) {
    if (fz_native_task_group_spawn(group_id, task_ref) < 0) {
      return -1;
    }
  }
  return 0;
}

int32_t fz_native_task_group_join(int32_t group_id) {
  pthread_mutex_lock(&fz_spawn_lock);
  fz_task_group_state* claimed = fz_task_group_by_id_locked(group_id);
  if (claimed == NULL || claimed->terminating) {
    pthread_mutex_unlock(&fz_spawn_lock);
    return -1;
  }
  claimed->terminating = 1;
  pthread_mutex_unlock(&fz_spawn_lock);
  int32_t first_failure = 0;
  for (;;) {
    int32_t next_handle = 0;
    pthread_mutex_lock(&fz_spawn_lock);
    fz_task_group_state* group = fz_task_group_by_id_locked(group_id);
    if (group == NULL || !group->in_use) {
      pthread_mutex_unlock(&fz_spawn_lock);
      return -1;
    }
    for (int i = 0; i < FZ_MAX_SPAWN_THREADS; i++) {
      fz_spawn_state* state = &fz_spawn_states[i];
      if (state->in_use && state->group_id == group_id && !state->detached) {
        next_handle = state->handle;
        break;
      }
    }
    if (next_handle == 0) {
      group->in_use = 0;
      pthread_mutex_unlock(&fz_spawn_lock);
      return first_failure;
    }
    pthread_mutex_unlock(&fz_spawn_lock);
    int32_t joined = 0;
    int status = fz_task_join_owned(next_handle, &joined);
    if (status != 0) {
      pthread_mutex_lock(&fz_spawn_lock);
      group = fz_task_group_by_id_locked(group_id);
      if (group != NULL) group->terminating = 0;
      pthread_mutex_unlock(&fz_spawn_lock);
      return status;
    }
    if (first_failure == 0 && joined != 0) {
      first_failure = joined;
    }
  }
}

int32_t fz_native_task_group_cancel(int32_t group_id) {
  pthread_t threads[FZ_MAX_SPAWN_THREADS];
  int32_t handles[FZ_MAX_SPAWN_THREADS];
  int thread_count = 0;
  pthread_mutex_lock(&fz_spawn_lock);
  fz_task_group_state* group = fz_task_group_by_id_locked(group_id);
  if (group == NULL || group->terminating) {
    pthread_mutex_unlock(&fz_spawn_lock);
    return -1;
  }
  group->terminating = 1;
  for (int i = 0; i < FZ_MAX_SPAWN_THREADS; i++) {
    fz_spawn_state* state = &fz_spawn_states[i];
    if (state->in_use && state->group_id == group_id) {
      state->cancelled = 1;
      if (!state->detached && !state->joined && !pthread_equal(state->thread, pthread_self())) {
        state->joined = 1;
        threads[thread_count] = state->thread;
        handles[thread_count++] = state->handle;
      }
    }
  }
  pthread_mutex_unlock(&fz_spawn_lock);
  int result = 0;
  for (int i = 0; i < thread_count; i++) {
    int join_error = pthread_join(threads[i], NULL);
    pthread_mutex_lock(&fz_spawn_lock);
    fz_spawn_state* state = fz_spawn_state_by_handle_locked(handles[i]);
    if (state != NULL) {
      if (join_error == 0) memset(state, 0, sizeof(*state));
      else state->joined = 0;
    }
    pthread_mutex_unlock(&fz_spawn_lock);
    if (join_error != 0) result = -3;
  }
  pthread_mutex_lock(&fz_spawn_lock);
  group = fz_task_group_by_id_locked(group_id);
  if (group != NULL) {
    if (result == 0) {
      group->in_use = 0;
      group->active_count = 0;
    } else {
      // Preserve ownership of any pthread whose join failed so callers can retry.
      group->terminating = 0;
    }
  }
  pthread_mutex_unlock(&fz_spawn_lock);
  return result;
}

int32_t fz_native_task_group_join_all(int32_t group_id) {
  return fz_native_task_group_join(group_id);
}

int32_t fz_native_task_parallel_map(int32_t list_handle, int32_t task_ref) {
  int32_t count = fz_runtime_list_len(list_handle);
  if (count < 0) {
    return -1;
  }
  int32_t group_id = fz_native_task_group_begin();
  if (group_id < 0) {
    return -1;
  }
  if (fz_native_task_group_spawn_n(group_id, task_ref, count) < 0) {
    (void)fz_native_task_group_cancel(group_id);
    return -1;
  }
  return fz_native_task_group_join_all(group_id);
}

int32_t fz_native_timeout(int32_t timeout_ms) {
  if (timeout_ms < 0) {
    return -1;
  }
  fz_tls_async_deadline_ms = fz_now_ms() + (int64_t)timeout_ms;
  return 0;
}

int32_t fz_native_deadline(int32_t deadline_ms) {
  fz_tls_async_deadline_ms = (int64_t)deadline_ms;
  return 0;
}

int32_t fz_native_cancel(void) {
  fz_tls_async_cancelled = 1;
  return 0;
}

int32_t fz_native_recv(void) {
  if (fz_async_current_task_cancelled()) {
    return -1;
  }
  if (fz_async_deadline_expired()) {
    return -1;
  }
  return 0;
}

int32_t fz_native_yield(void) {
  sched_yield();
  return 0;
}

int32_t fz_native_checkpoint(void) {
  sched_yield();
  return 0;
}

int32_t fz_native_assert_eq_i32(int32_t left, int32_t right) {
  if (left != right) {
    fprintf(stderr, "assert.eq_i32 failed: left=%d right=%d\n", left, right);
    return -1;
  }
  return 0;
}

int32_t fz_native_pulse(void) {
  sched_yield();
  return 0;
}

"#
}
