use super::*;
use std::sync::Mutex;

type CompilerProbe = std::result::Result<Vec<&'static str>, String>;
static COMPILER_PROBE_CACHE: OnceLock<
    Mutex<BoundedCompilerCache<(String, std::ffi::OsString), CompilerProbe>>,
> = OnceLock::new();

fn compiler_probe_cache(
) -> &'static Mutex<BoundedCompilerCache<(String, std::ffi::OsString), CompilerProbe>> {
    COMPILER_PROBE_CACHE.get_or_init(|| {
        Mutex::new(BoundedCompilerCache::new(
            "compiler_probe",
            "FZ_COMPILER_PROBE_CACHE",
            CompilerCacheLimits {
                max_entries: 64,
                max_estimated_payload_bytes: 1024 * 1024,
            },
        ))
    })
}

pub(super) fn cache_retention() -> Option<NamedCompilerCacheRetention> {
    compiler_probe_cache()
        .lock()
        .ok()
        .map(|cache| cache.snapshot())
}

pub(super) fn apply_profile_optimization_flags(
    cmd: &mut Command,
    profile: BuildProfile,
    manifest: Option<&manifest::Manifest>,
) {
    let optimize_override = manifest
        .and_then(|manifest| profile_config(manifest, profile))
        .and_then(|config| config.optimize);
    match (profile, optimize_override) {
        (_, Some(true)) => {
            cmd.arg("-O3");
            cmd.arg("-fomit-frame-pointer");
            cmd.arg("-fno-semantic-interposition");
        }
        (_, Some(false)) => {
            cmd.arg("-O0");
        }
        (BuildProfile::Dev, None) => {
            cmd.arg("-O0");
        }
        (BuildProfile::Release, None) => {
            cmd.arg("-O3");
            cmd.arg("-fomit-frame-pointer");
            cmd.arg("-fno-semantic-interposition");
        }
        (BuildProfile::Verify, None) => {
            cmd.arg("-O1").arg("-g");
        }
        (BuildProfile::Strict, None) => {
            cmd.arg("-O2").arg("-g");
        }
    }
}

pub(super) fn apply_pgo_flags(cmd: &mut Command) -> Result<()> {
    let pgo = configured_pgo();
    if let Some(dir) = pgo.generate_dir {
        std::fs::create_dir_all(&dir).with_context(|| {
            format!(
                "failed creating PGO profile generation directory: {}",
                dir.display()
            )
        })?;
        cmd.arg(format!("-fprofile-generate={}", dir.display()));
    }
    if let Some(profile) = pgo.use_profile {
        if !profile.exists() {
            bail!("PGO profile data not found: {}", profile.display());
        }
        cmd.arg(format!("-fprofile-use={}", profile.display()));
        cmd.arg("-fprofile-correction");
    }
    Ok(())
}

pub(super) fn archiver_candidates() -> Vec<String> {
    if let Ok(explicit) = std::env::var("FZ_AR") {
        if !explicit.trim().is_empty() {
            return vec![explicit];
        }
    }
    vec!["ar".to_string()]
}

pub(super) fn linker_candidates() -> Vec<String> {
    if let Ok(explicit) = std::env::var("FZ_CC") {
        if !explicit.trim().is_empty() {
            return vec![explicit];
        }
    }
    let mut candidates = Vec::new();
    let target = std::env::var("TARGET")
        .ok()
        .filter(|target| !target.trim().is_empty())
        .unwrap_or_else(|| {
            if cfg!(target_os = "macos") {
                "apple-darwin".to_string()
            } else if cfg!(target_os = "linux") {
                "linux".to_string()
            } else {
                String::new()
            }
        })
        .to_ascii_lowercase();
    if target.contains("apple-darwin") {
        candidates.push("clang".to_string());
        candidates.push("cc".to_string());
        candidates.push("gcc".to_string());
    } else if target.contains("linux") {
        candidates.push("/opt/rocm/llvm/bin/clang".to_string());
        candidates.push("/opt/rocm/core-7.14/lib/llvm/bin/clang".to_string());
        for version in (15..=21).rev() {
            candidates.push(format!("clang-{version}"));
        }
        candidates.push("clang".to_string());
        candidates.push("cc".to_string());
        candidates.push("gcc".to_string());
    } else {
        candidates.push("clang".to_string());
        candidates.push("cc".to_string());
        candidates.push("gcc".to_string());
    }
    candidates
}

pub(super) fn apply_target_link_flags(cmd: &mut Command) {
    if let Ok(target) = std::env::var("TARGET") {
        let target = target.trim();
        if !target.is_empty() {
            cmd.arg("-target").arg(target);
        }
    }
}

pub(super) fn apply_manifest_link_args(cmd: &mut Command, manifest: Option<&manifest::Manifest>) {
    let Some(manifest) = manifest else {
        return;
    };
    for search in &manifest.link.search {
        let trimmed = search.trim();
        if !trimmed.is_empty() {
            cmd.arg(format!("-L{trimmed}"));
        }
    }
    for lib in &manifest.link.libs {
        let trimmed = lib.trim();
        if !trimmed.is_empty() {
            cmd.arg(format!("-l{trimmed}"));
        }
    }
    if cfg!(target_vendor = "apple") {
        for framework in &manifest.link.frameworks {
            let trimmed = framework.trim();
            if !trimmed.is_empty() {
                cmd.arg("-framework").arg(trimmed);
            }
        }
    }
}

pub(super) fn apply_extra_linker_args(cmd: &mut Command) {
    if let Ok(extra) = std::env::var("FZ_LINKER_ARGS") {
        for arg in extra.split_whitespace() {
            if !arg.trim().is_empty() {
                cmd.arg(arg);
            }
        }
    }
}

pub(super) fn profile_config(
    manifest: &manifest::Manifest,
    profile: BuildProfile,
) -> Option<&manifest::Profile> {
    match profile {
        BuildProfile::Dev => manifest.profiles.dev.as_ref(),
        BuildProfile::Release => manifest.profiles.release.as_ref(),
        BuildProfile::Verify => manifest.profiles.verify.as_ref(),
        BuildProfile::Strict => manifest.profiles.strict.as_ref(),
    }
}

pub(super) fn unsafe_contracts_enforced(
    manifest: Option<&manifest::Manifest>,
    profile: BuildProfile,
) -> bool {
    if let Some(manifest) = manifest {
        let unsafe_policy = &manifest.unsafe_policy;
        return match profile {
            BuildProfile::Dev => unsafe_policy.enforce_dev.unwrap_or(false),
            BuildProfile::Verify => unsafe_policy.enforce_verify.unwrap_or(true),
            BuildProfile::Release => unsafe_policy.enforce_release.unwrap_or(true),
            BuildProfile::Strict => unsafe_policy.enforce_strict.unwrap_or(true),
        };
    }
    !matches!(profile, BuildProfile::Dev)
}

pub(super) fn unsafe_scope_policy(
    manifest: Option<&manifest::Manifest>,
) -> (Vec<String>, Vec<String>) {
    let Some(manifest) = manifest else {
        return (Vec::new(), Vec::new());
    };
    (
        manifest.unsafe_policy.deny_unsafe_in.clone(),
        manifest.unsafe_policy.allow_unsafe_in.clone(),
    )
}

// LLVM IR uses opaque pointers. Probe the compiler rather than infer support
// from its executable name: `cc` may be Clang on macOS and GCC on Linux.
pub(super) fn configure_llvm_ir_compiler(cmd: &mut Command, tool: &str) -> Result<()> {
    use std::io::Write;
    use std::process::Stdio;
    let key = (
        tool.to_string(),
        std::env::var_os("PATH").unwrap_or_default(),
    );
    let mut cache = compiler_probe_cache()
        .lock()
        .map_err(|_| anyhow!("LLVM compiler probe cache is poisoned"))?;
    let result = if let Some(cached) = cache.get(&key) {
        cached.clone()
    } else {
        let mut errors = Vec::new();
        let probed = 'probe: {
            for flags in [vec![], vec!["-mllvm", "-opaque-pointers"]] {
                let mut probe = Command::new(tool);
                probe
                    .args(&flags)
                    .args(["-x", "ir", "-c", "-", "-o", "/dev/null"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped());
                let mut child = match probe.spawn() {
                    Ok(child) => child,
                    Err(error) => break 'probe Err(format!("{tool} unavailable: {error}")),
                };
                let input = b"define i32 @fz_opaque_pointer_probe(ptr %p) { ret i32 0 }\n";
                let written = child
                    .stdin
                    .take()
                    .expect("piped compiler stdin")
                    .write_all(input);
                match child.wait_with_output() {
                    Ok(output) if output.status.success() && written.is_ok() => {
                        break 'probe Ok(flags)
                    }
                    Ok(output) => errors.push(String::from_utf8_lossy(&output.stderr).into_owned()),
                    Err(error) => errors.push(error.to_string()),
                }
            }
            Err(format!(
                "{tool} cannot compile opaque-pointer LLVM IR: {}",
                errors.join("\n")
            ))
        };
        let estimated_payload_bytes =
            key.0
                .len()
                .saturating_add(key.1.len())
                .saturating_add(match &probed {
                    Ok(flags) => flags.iter().map(|flag| flag.len()).sum(),
                    Err(error) => error.len(),
                });
        let _ = cache.insert(key, probed.clone(), estimated_payload_bytes);
        probed
    };
    match result {
        Ok(flags) => {
            cmd.args(&flags);
            Ok(())
        }
        Err(error) => Err(anyhow!(error.clone())),
    }
}
