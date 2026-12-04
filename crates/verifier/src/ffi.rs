use fir::VerifierFunction;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub struct TypeBoundaryViolation {
    pub path: String,
    pub ty: String,
    pub reason: Option<String>,
}

pub fn ffi_type_violation(
    module: &fir::FirModule,
    ty: &ast::Type,
) -> Option<TypeBoundaryViolation> {
    find_ffi_type_violation(
        ty,
        module,
        &collect_repr_c_names(module),
        &ty.to_string(),
        &mut BTreeSet::new(),
    )
}

pub(crate) fn extern_c_import_requires_unsafe(
    function: VerifierFunction<'_>,
    module: &fir::FirModule,
) -> bool {
    is_extern_c_import(function)
        && !function.is_unsafe
        && (ffi_type_requires_unsafe(function.return_type, module, &mut BTreeSet::new())
            || function
                .params
                .iter()
                .any(|param| ffi_type_requires_unsafe(&param.ty, module, &mut BTreeSet::new())))
}

fn ffi_type_requires_unsafe(
    ty: &ast::Type,
    module: &fir::FirModule,
    visiting: &mut BTreeSet<String>,
) -> bool {
    match ty {
        ast::Type::Ptr { .. } | ast::Type::Ref { .. } | ast::Type::Slice(_) => true,
        ast::Type::Function { params, ret } => {
            params
                .iter()
                .any(|param| ffi_type_requires_unsafe(param, module, visiting))
                || ffi_type_requires_unsafe(ret, module, visiting)
        }
        ast::Type::Named { name, args } => {
            if args
                .iter()
                .any(|arg| ffi_type_requires_unsafe(arg, module, visiting))
            {
                return true;
            }
            let key = ty.to_string();
            if !visiting.insert(key.clone()) {
                return false;
            }
            let requires_unsafe = module.struct_defs.get(name).is_some_and(|item| {
                item.fields
                    .iter()
                    .any(|field| ffi_type_requires_unsafe(&field.ty, module, visiting))
            }) || module.enum_defs.get(name).is_some_and(|item| {
                item.variants.iter().any(|variant| {
                    variant
                        .payload
                        .iter()
                        .any(|payload| ffi_type_requires_unsafe(payload, module, visiting))
                        || variant
                            .named_payload
                            .iter()
                            .any(|field| ffi_type_requires_unsafe(&field.ty, module, visiting))
                })
            });
            visiting.remove(&key);
            requires_unsafe
        }
        ast::Type::Array { elem, .. }
        | ast::Type::Option(elem)
        | ast::Type::Vec(elem)
        | ast::Type::Set(elem)
        | ast::Type::Deque(elem)
        | ast::Type::Ring(elem)
        | ast::Type::Future(elem) => ffi_type_requires_unsafe(elem, module, visiting),
        ast::Type::Result { ok, err } => {
            ffi_type_requires_unsafe(ok, module, visiting)
                || ffi_type_requires_unsafe(err, module, visiting)
        }
        ast::Type::Map { key, value } => {
            ffi_type_requires_unsafe(key, module, visiting)
                || ffi_type_requires_unsafe(value, module, visiting)
        }
        ast::Type::Tuple(items) => items
            .iter()
            .any(|item| ffi_type_requires_unsafe(item, module, visiting)),
        _ => false,
    }
}

pub(crate) fn extern_c_import_pointer_param_missing_contract(
    function: VerifierFunction<'_>,
) -> Option<&str> {
    if !is_extern_c_import(function) {
        return None;
    }
    for param in function.params {
        if !matches!(param.ty, ast::Type::Ptr { .. }) {
            continue;
        }
        let tagged = param.name.ends_with("_owned")
            || param.name.ends_with("_borrowed")
            || param.name.ends_with("_out")
            || param.name.ends_with("_inout");
        let ctx_param = param.name.ends_with("_ctx") || param.name.ends_with("_context");
        if !ctx_param && (!tagged || !has_len_pair(function, &param.name)) {
            return Some(param.name.as_str());
        }
    }
    None
}

pub(crate) fn callback_param_missing_adjacent_context_anchor(
    function: VerifierFunction<'_>,
) -> Option<&str> {
    if !is_extern_c_import(function) {
        return None;
    }
    for (index, param) in function.params.iter().enumerate() {
        if !is_callback_param(&param.ty) {
            continue;
        }
        let prev_is_anchor = if index > 0 {
            function
                .params
                .get(index - 1)
                .is_some_and(|neighbor| is_context_anchor_name(&neighbor.name))
        } else {
            false
        };
        let next_is_anchor = function
            .params
            .get(index + 1)
            .is_some_and(|neighbor| is_context_anchor_name(&neighbor.name));
        let has_adjacent_anchor = prev_is_anchor || next_is_anchor;
        if !has_adjacent_anchor {
            return Some(param.name.as_str());
        }
    }
    None
}

fn is_callback_param(ty: &ast::Type) -> bool {
    matches!(ty, ast::Type::Function { .. })
}

pub(crate) fn collect_repr_c_names(module: &fir::FirModule) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for (name, item) in &module.struct_defs {
        if ast::is_repr_c(item.repr.as_deref()) {
            names.insert(name.clone());
        }
    }
    for (name, item) in &module.enum_defs {
        if ast::is_repr_c(item.repr.as_deref()) {
            names.insert(name.clone());
        }
    }
    names
}

pub(crate) fn extern_c_unstable_ffi_type(
    function: VerifierFunction<'_>,
    module: &fir::FirModule,
    repr_c_names: &BTreeSet<String>,
) -> Option<String> {
    if !(function.is_extern && function.abi.as_deref() == Some("c")) {
        return None;
    }
    let boundary_kind = if function.has_body {
        "export"
    } else {
        "import"
    };
    if let Some(violation) = find_ffi_type_violation(
        function.return_type,
        module,
        repr_c_names,
        &function.return_type.to_string(),
        &mut BTreeSet::new(),
    ) {
        let detail = ffi_violation_detail(&violation, &function.return_type.to_string());
        return Some(format!(
            "extern C {boundary_kind} `{}` uses unstable return type `{}`{}",
            function.name, function.return_type, detail
        ));
    }
    for param in function.params {
        if let Some(violation) = find_ffi_type_violation(
            &param.ty,
            module,
            repr_c_names,
            &param.ty.to_string(),
            &mut BTreeSet::new(),
        ) {
            let detail = ffi_violation_detail(&violation, &param.ty.to_string());
            return Some(format!(
                "extern C {boundary_kind} `{}` parameter `{}` uses unstable type `{}`{}",
                function.name, param.name, param.ty, detail
            ));
        }
    }
    None
}

fn is_extern_c_import(function: VerifierFunction<'_>) -> bool {
    function.is_extern && function.abi.as_deref() == Some("c") && !function.has_body
}

fn is_rpc_import(function: VerifierFunction<'_>) -> bool {
    function.is_extern && function.abi.as_deref() == Some("rpc") && !function.has_body
}

pub(crate) fn rpc_param_payload_violation(
    function: VerifierFunction<'_>,
    module: &fir::FirModule,
) -> Option<(String, TypeBoundaryViolation)> {
    if !is_rpc_import(function) {
        return None;
    }
    function.params.iter().find_map(|param| {
        rpc_payload_violation(
            &param.ty,
            module,
            &param.ty.to_string(),
            &mut BTreeSet::new(),
        )
        .map(|violation| (param.name.clone(), violation))
    })
}

pub(crate) fn rpc_return_payload_violation(
    function: VerifierFunction<'_>,
    module: &fir::FirModule,
) -> Option<TypeBoundaryViolation> {
    if !is_rpc_import(function) {
        return None;
    }
    rpc_payload_violation(
        function.return_type,
        module,
        &function.return_type.to_string(),
        &mut BTreeSet::new(),
    )
}

fn find_ffi_type_violation(
    ty: &ast::Type,
    module: &fir::FirModule,
    repr_c_names: &BTreeSet<String>,
    path: &str,
    visiting: &mut BTreeSet<String>,
) -> Option<TypeBoundaryViolation> {
    match ty {
        ast::Type::Never
        | ast::Type::Void
        | ast::Type::Bool
        | ast::Type::Char
        | ast::Type::Float { .. }
        | ast::Type::ISize
        | ast::Type::USize
        | ast::Type::Int { .. } => None,
        ast::Type::Ptr { to, .. } => {
            find_ffi_type_violation(to, module, repr_c_names, path, visiting)
        }
        ast::Type::Named { name, args } => {
            if !args.is_empty() || !repr_c_names.contains(name) {
                return boundary_violation(path, ty);
            }
            let key = format!("ffi:{ty}");
            if !visiting.insert(key.clone()) {
                return None;
            }
            let violation = if let Some(item) = module.struct_defs.get(name) {
                item.fields.iter().find_map(|field| {
                    (!ast::is_repr_c_field_type(&field.ty)).then(|| TypeBoundaryViolation {
                        path: format!("{path}.{}", field.name),
                        ty: field.ty.to_string(),
                        reason: Some(format!(
                            "repr(C) struct fields support only fixed-width scalar values and raw pointers; `{}` has unsupported field type `{}`",
                            item.name, field.ty
                        )),
                    })
                })
            } else if let Some(item) = module.enum_defs.get(name) {
                item.variants
                    .iter()
                    .find(|variant| {
                        !variant.payload.is_empty() || !variant.named_payload.is_empty()
                    })
                    .map(|_| TypeBoundaryViolation {
                        path: path.to_string(),
                        ty: ty.to_string(),
                        reason: Some(format!(
                            "repr(C) enum `{name}` has payload variants; only C-style fieldless enums are supported"
                        )),
                    })
            } else {
                boundary_violation(path, ty)
            };
            visiting.remove(&key);
            violation
        }
        ast::Type::Function { params, ret } => params
            .iter()
            .enumerate()
            .find_map(|(index, param)| {
                find_ffi_type_violation(
                    param,
                    module,
                    repr_c_names,
                    &format!("{path}.param[{index}]"),
                    visiting,
                )
            })
            .or_else(|| {
                find_ffi_type_violation(
                    ret,
                    module,
                    repr_c_names,
                    &format!("{path}.return"),
                    visiting,
                )
            }),
        _ => boundary_violation(path, ty),
    }
}

fn rpc_payload_violation(
    ty: &ast::Type,
    module: &fir::FirModule,
    path: &str,
    visiting: &mut BTreeSet<String>,
) -> Option<TypeBoundaryViolation> {
    match ty {
        ast::Type::Never
        | ast::Type::Ptr { .. }
        | ast::Type::Ref { .. }
        | ast::Type::Slice(_)
        | ast::Type::Function { .. }
        | ast::Type::Future(_)
        | ast::Type::DynTrait(_)
        | ast::Type::SimdVector(_)
        | ast::Type::SimdMask(_) => boundary_violation(path, ty),
        ast::Type::Array { elem, .. }
        | ast::Type::Option(elem)
        | ast::Type::Vec(elem)
        | ast::Type::Set(elem)
        | ast::Type::Deque(elem)
        | ast::Type::Ring(elem) => {
            rpc_payload_violation(elem, module, &format!("{path}.element"), visiting)
        }
        ast::Type::Result { ok, err } => {
            rpc_payload_violation(ok, module, &format!("{path}.ok"), visiting)
                .or_else(|| rpc_payload_violation(err, module, &format!("{path}.err"), visiting))
        }
        ast::Type::Map { key, value } => {
            rpc_payload_violation(key, module, &format!("{path}.key"), visiting).or_else(|| {
                rpc_payload_violation(value, module, &format!("{path}.value"), visiting)
            })
        }
        ast::Type::Tuple(items) => items.iter().enumerate().find_map(|(index, item)| {
            rpc_payload_violation(item, module, &format!("{path}[{index}]"), visiting)
        }),
        ast::Type::Named { name, args } => {
            if let Some(violation) = args.iter().enumerate().find_map(|(index, arg)| {
                rpc_payload_violation(arg, module, &format!("{path}.type_arg[{index}]"), visiting)
            }) {
                return Some(violation);
            }
            let key = format!("rpc:{ty}");
            if !visiting.insert(key.clone()) {
                return None;
            }
            let violation = if let Some(item) = module.struct_defs.get(name) {
                let bindings = generic_bindings(&item.generics, args);
                item.fields.iter().find_map(|field| {
                    let field_ty = substitute_typevars(&field.ty, &bindings);
                    rpc_payload_violation(
                        &field_ty,
                        module,
                        &format!("{path}.{}", field.name),
                        visiting,
                    )
                })
            } else if let Some(item) = module.enum_defs.get(name) {
                let bindings = generic_bindings(&item.generics, args);
                item.variants.iter().find_map(|variant| {
                    variant
                        .payload
                        .iter()
                        .enumerate()
                        .find_map(|(index, payload)| {
                            let payload_ty = substitute_typevars(payload, &bindings);
                            rpc_payload_violation(
                                &payload_ty,
                                module,
                                &format!("{path}::{}[{index}]", variant.name),
                                visiting,
                            )
                        })
                        .or_else(|| {
                            variant.named_payload.iter().find_map(|field| {
                                let field_ty = substitute_typevars(&field.ty, &bindings);
                                rpc_payload_violation(
                                    &field_ty,
                                    module,
                                    &format!("{path}::{}.{}", variant.name, field.name),
                                    visiting,
                                )
                            })
                        })
                })
            } else {
                None
            };
            visiting.remove(&key);
            violation
        }
        _ => None,
    }
}

fn boundary_violation(path: &str, ty: &ast::Type) -> Option<TypeBoundaryViolation> {
    Some(TypeBoundaryViolation {
        path: path.to_string(),
        ty: ty.to_string(),
        reason: None,
    })
}

fn ffi_violation_detail(violation: &TypeBoundaryViolation, root_type: &str) -> String {
    let nested = (violation.path != root_type).then(|| {
        format!(
            "nested path `{}` has unstable type `{}`",
            violation.path, violation.ty
        )
    });
    nested
        .into_iter()
        .chain(violation.reason.iter().cloned())
        .map(|detail| format!("; {detail}"))
        .collect()
}

fn generic_bindings(
    generics: &[ast::GenericParam],
    args: &[ast::Type],
) -> BTreeMap<String, ast::Type> {
    generics
        .iter()
        .zip(args)
        .map(|(generic, arg)| (generic.name.clone(), arg.clone()))
        .collect()
}

fn substitute_typevars(ty: &ast::Type, bindings: &BTreeMap<String, ast::Type>) -> ast::Type {
    match ty {
        ast::Type::TypeVar(name) => bindings.get(name).cloned().unwrap_or_else(|| ty.clone()),
        ast::Type::Ptr { mutable, to } => ast::Type::Ptr {
            mutable: *mutable,
            to: Box::new(substitute_typevars(to, bindings)),
        },
        ast::Type::Ref {
            mutable,
            lifetime,
            to,
        } => ast::Type::Ref {
            mutable: *mutable,
            lifetime: lifetime.clone(),
            to: Box::new(substitute_typevars(to, bindings)),
        },
        ast::Type::Slice(inner) => ast::Type::Slice(Box::new(substitute_typevars(inner, bindings))),
        ast::Type::Array { elem, len } => ast::Type::Array {
            elem: Box::new(substitute_typevars(elem, bindings)),
            len: *len,
        },
        ast::Type::Result { ok, err } => ast::Type::Result {
            ok: Box::new(substitute_typevars(ok, bindings)),
            err: Box::new(substitute_typevars(err, bindings)),
        },
        ast::Type::Map { key, value } => ast::Type::Map {
            key: Box::new(substitute_typevars(key, bindings)),
            value: Box::new(substitute_typevars(value, bindings)),
        },
        ast::Type::Set(inner) => ast::Type::Set(Box::new(substitute_typevars(inner, bindings))),
        ast::Type::Deque(inner) => ast::Type::Deque(Box::new(substitute_typevars(inner, bindings))),
        ast::Type::Ring(inner) => ast::Type::Ring(Box::new(substitute_typevars(inner, bindings))),
        ast::Type::Option(inner) => {
            ast::Type::Option(Box::new(substitute_typevars(inner, bindings)))
        }
        ast::Type::Vec(inner) => ast::Type::Vec(Box::new(substitute_typevars(inner, bindings))),
        ast::Type::Future(inner) => {
            ast::Type::Future(Box::new(substitute_typevars(inner, bindings)))
        }
        ast::Type::Function { params, ret } => ast::Type::Function {
            params: params
                .iter()
                .map(|param| substitute_typevars(param, bindings))
                .collect(),
            ret: Box::new(substitute_typevars(ret, bindings)),
        },
        ast::Type::Tuple(items) => ast::Type::Tuple(
            items
                .iter()
                .map(|item| substitute_typevars(item, bindings))
                .collect(),
        ),
        ast::Type::Named { name, args } if args.is_empty() && bindings.contains_key(name) => {
            bindings[name].clone()
        }
        ast::Type::Named { name, args } => ast::Type::Named {
            name: name.clone(),
            args: args
                .iter()
                .map(|arg| substitute_typevars(arg, bindings))
                .collect(),
        },
        _ => ty.clone(),
    }
}

fn pointer_base_name(name: &str) -> String {
    for suffix in ["_borrowed", "_owned", "_out", "_inout"] {
        if let Some(stripped) = name.strip_suffix(suffix) {
            return stripped.to_string();
        }
    }
    name.to_string()
}

fn has_len_pair(function: VerifierFunction<'_>, pointer_param_name: &str) -> bool {
    let base = pointer_base_name(pointer_param_name);
    let expected = format!("{base}_len");
    function.params.iter().any(|candidate| {
        matches!(candidate.ty, ast::Type::USize)
            && (candidate.name == "len"
                || candidate.name == expected
                || candidate.name == format!("{base}_bytes"))
    })
}

fn is_context_anchor_name(name: &str) -> bool {
    name.ends_with("_ctx") || name.ends_with("_context")
}
