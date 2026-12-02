#!/usr/bin/env python3
"""Run compiler regressions against this checkout, including both native backends."""
import os
import re
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CHECKS = [
    ("driver", "lsp::"),
    ("driver", "cross_backend_trait_defaults"),
    ("hir", "trait_"),
    ("driver", "manual_memory"),
    ("driver", "physical_heap"),
    ("driver", "native_collection_snapshots"),
    ("driver", "cross_backend_fixed_array_access"),
    ("driver", "cross_backend_computed_arrays"),
    ("driver", "cross_backend_array_copies_and_return_snapshots"),
    ("hir", "fixed_array_indexed_writes"),
    ("driver", "verify_borrow_analysis_nested_calls_and_deferred_lifo"),
    ("hir", "mutable_borrow_"),
    ("hir", "mutable_owner_and_mutable_reference_reborrow"),
    ("hir", "deferred_"),
    ("driver", "cross_backend_nested_conditional_values"),
    ("driver", "cross_backend_native_workers_overlap_at_a_host_barrier"),
    ("driver", "native_task_runtime_reclaims_workers_and_serializes_group_cancellation"),
    ("driver", "every_runtime_import_has_one_typed_native_abi"),
    ("driver", "linux_and_macos_adapters_share_the_simd_memory_contract"),
    ("driver", "host_backed_bytes_runtime_reads_slices_decodes_and_rewrites_binary_payloads"),
    ("driver", "native_run_host_backends_preserves_"),
    ("driver", "host_backed_http_read_"),
    ("driver", "portable_simd_raw_pointer_memory_executes_on_native_backends"),
    ("driver", "cross_backend_projects_fields_of_returned_and_nested_structs"),
    ("driver", "cross_backend_fzbounds_reuses_ring_storage_and_checks_capacity"),
    ("driver", "cross_backend_return_match_evaluates_values_before_deferred_cleanup"),
    ("driver", "dx_check"),
    ("hir", "test_watchdog"),
    ("driver", "cross_backend_library_exports_remain_identical"),
]


def main():
    for package, check in CHECKS:
        result = subprocess.run(
            [os.environ.get("CARGO", "cargo"), "test", "-q", "-p", package, check],
            cwd=ROOT, capture_output=True, text=True, timeout=300,
        )
        if result.returncode:
            raise RuntimeError(f"{package}/{check} failed:\n{result.stdout}\n{result.stderr}")
        if not re.search(r"test result: ok\. [1-9][0-9]* passed", result.stdout):
            raise RuntimeError(f"{package}/{check} did not execute a regression")
    print("compiler-correctness-ok")


if __name__ == "__main__":
    main()
