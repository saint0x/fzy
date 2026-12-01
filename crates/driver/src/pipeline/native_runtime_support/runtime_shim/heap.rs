pub(super) fn section() -> String {
    format!(
        "#define FZ_HEAP_ALIGNMENT {}\n{}\n{}\n",
        ast::PORTABLE_SIMD_ALIGNMENT,
        include_str!("heap/allocator.c"),
        include_str!("heap/api.c")
    )
}
