/// Native adapters select an ISA; they do not change the language memory layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NativeSimdIsa {
    Sse2,
    Neon,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NativeTargetProfile {
    pub(crate) os: &'static str,
    pub(crate) arch: &'static str,
    pub(crate) pointer_bytes: u8,
    pub(crate) simd_isa: NativeSimdIsa,
}

impl NativeTargetProfile {
    pub(crate) fn for_platform(os: &'static str, arch: &'static str) -> Option<Self> {
        if !matches!(os, "linux" | "macos") {
            return None;
        }
        let simd_isa = match arch {
            "x86_64" => NativeSimdIsa::Sse2,
            "aarch64" => NativeSimdIsa::Neon,
            _ => return None,
        };
        Some(Self {
            os,
            arch,
            pointer_bytes: 8,
            simd_isa,
        })
    }

    pub(crate) fn host() -> Option<Self> {
        Self::for_platform(std::env::consts::OS, std::env::consts::ARCH)
    }
}

pub(crate) fn portable_simd_memory_layout(kind: &str) -> Option<ast::SimdMemoryLayout> {
    ast::Type::parse_builtin_simd_alias(kind)?.simd_memory_layout()
}

pub(crate) fn portable_simd_pointer_alignment(kind: &str, op: &str) -> Option<i64> {
    op.contains("_aligned_")
        .then(|| portable_simd_memory_layout(kind).map(|layout| i64::from(layout.alignment)))
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn linux_and_macos_adapters_share_the_simd_memory_contract() {
        for os in ["linux", "macos"] {
            for arch in ["x86_64", "aarch64"] {
                let target = NativeTargetProfile::for_platform(os, arch).unwrap();
                assert_eq!(target.pointer_bytes, 8);
                assert_eq!(
                    target.simd_isa,
                    if arch == "x86_64" {
                        NativeSimdIsa::Sse2
                    } else {
                        NativeSimdIsa::Neon
                    }
                );
                for kind in ["i32x4", "u32x4", "f32x4"] {
                    let layout = portable_simd_memory_layout(kind).unwrap();
                    assert_eq!(
                        (
                            layout.bytes,
                            layout.alignment,
                            layout.lane_bytes,
                            layout.lanes
                        ),
                        (16, 16, 4, 4)
                    );
                    assert_eq!(
                        portable_simd_pointer_alignment(kind, "_load_aligned_ptr"),
                        Some(16)
                    );
                    assert_eq!(
                        portable_simd_pointer_alignment(kind, "_load_unaligned_ptr"),
                        None
                    );
                }
                let mask = portable_simd_memory_layout("mask32x4").unwrap();
                assert_eq!(
                    (mask.bytes, mask.alignment, mask.lane_bytes, mask.lanes),
                    (4, 4, 1, 4)
                );
            }
        }
        assert!(NativeTargetProfile::for_platform("linux", "riscv64").is_none());
        assert!(portable_simd_memory_layout("i32x8").is_none());
        assert!(NativeTargetProfile::host().is_some());
    }
}

pub(crate) fn native_target_profile_report() -> serde_json::Value {
    let profile = NativeTargetProfile::host();
    serde_json::json!({
        "os": profile.map(|target| target.os).unwrap_or(std::env::consts::OS),
        "arch": profile.map(|target| target.arch).unwrap_or(std::env::consts::ARCH),
        "pointerBytes": profile.map(|target| target.pointer_bytes).unwrap_or(std::mem::size_of::<usize>() as u8),
        "simdAdapter": profile.map(|target| match target.simd_isa { NativeSimdIsa::Sse2 => "sse2", NativeSimdIsa::Neon => "neon" }),
        "simdVectorBytes": 16,
        "simdVectorAlignment": ast::PORTABLE_SIMD_ALIGNMENT,
        "simdMaskBytes": 4,
        "simdMaskAlignment": 4,
        "explicitAllocationMinimumAlignment": ast::PORTABLE_SIMD_ALIGNMENT,
    })
}
