use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NativeAbiType {
    I32,
    I64,
    F32,
    F64,
    Pointer,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NativeRuntimeSignature {
    pub params: Vec<NativeAbiType>,
    pub ret: Option<NativeAbiType>,
}

fn scalar_abi(ty: &ast::Type) -> Result<NativeAbiType, String> {
    Ok(match ty {
        ast::Type::Ptr { .. } | ast::Type::ISize | ast::Type::USize => NativeAbiType::Pointer,
        ast::Type::Float { bits: 32 } => NativeAbiType::F32,
        ast::Type::Float { bits: 64 } => NativeAbiType::F64,
        ast::Type::Int { bits: 64, .. } => NativeAbiType::I64,
        ast::Type::Int {
            bits: 8 | 16 | 32, ..
        }
        | ast::Type::Bool
        | ast::Type::Char
        | ast::Type::Str
        | ast::Type::Bytes
        | ast::Type::Named { .. }
        | ast::Type::Function { .. }
        | ast::Type::Future(_) => NativeAbiType::I32,
        _ => return Err(format!("runtime ABI has no scalar mapping for `{ty}`")),
    })
}

pub(crate) fn native_runtime_signature(
    import: &NativeRuntimeImport,
) -> Result<NativeRuntimeSignature, String> {
    use NativeAbiType::{Pointer, I32};
    // Source arrays/slices are expanded at the GPU runtime boundary; this is
    // transport ABI, not a different source-language signature in each backend.
    let expanded = match import.callee {
        // The bare close statement discards the status returned by the same
        // C symbol exposed as http.close; the transport ABI remains identical.
        "close" => Some((vec![I32], Some(I32))),
        "gpu.upload_f32" | "gpu.upload_i32" | "gpu.upload_u32" => {
            Some((vec![I32, Pointer, I32], Some(I32)))
        }
        "gpu.download_f32" | "gpu.download_i32" | "gpu.download_u32" => {
            Some((vec![I32], Some(Pointer)))
        }
        "gpu.slice" => Some((vec![I32; import.arity], Some(Pointer))),
        "gpu.launch0" | "gpu.launch1" | "gpu.launch2" | "gpu.launch3" | "gpu.launch4" => {
            let mut params = vec![I32; 5];
            params.extend(std::iter::repeat_n(Pointer, import.arity.saturating_sub(5)));
            Some((params, Some(I32)))
        }
        _ => None,
    };
    if let Some((params, ret)) = expanded {
        return Ok(NativeRuntimeSignature { params, ret });
    }
    let (params, ret) = hir::runtime_call_signature(import.callee).ok_or_else(|| {
        format!(
            "runtime import `{}` has no typed source signature",
            import.callee
        )
    })?;
    if params.len() != import.arity {
        return Err(format!(
            "runtime import `{}` declares {} arguments but its typed signature has {}",
            import.callee,
            import.arity,
            params.len()
        ));
    }
    let params = params
        .iter()
        .map(scalar_abi)
        .collect::<Result<Vec<_>, _>>()?;
    let ret = if matches!(ret, ast::Type::Void | ast::Type::Never) {
        None
    } else {
        Some(scalar_abi(&ret)?)
    };
    Ok(NativeRuntimeSignature { params, ret })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_runtime_import_has_one_typed_native_abi() {
        let mut symbols = std::collections::HashMap::new();
        for import in native_runtime_imports() {
            let signature = native_runtime_signature(import)
                .unwrap_or_else(|error| panic!("{}: {error}", import.callee));
            if let Some(previous) = symbols.insert(import.symbol, signature.clone()) {
                assert_eq!(
                    previous, signature,
                    "aliases of {} disagree on the C ABI",
                    import.symbol
                );
            }
        }
        let half = native_runtime_imports()
            .find(|import| import.callee == "bytes.read_f16_le")
            .unwrap();
        assert_eq!(
            native_runtime_signature(half).unwrap().ret,
            Some(NativeAbiType::F32)
        );
        let freeze = native_runtime_imports()
            .find(|import| import.callee == "mem.freeze")
            .unwrap();
        assert_eq!(native_runtime_signature(freeze).unwrap().ret, None);
    }
}
