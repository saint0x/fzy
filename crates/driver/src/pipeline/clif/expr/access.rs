use super::*;

pub(super) fn clif_emit_field_expr(
    builder: &mut FunctionBuilder,
    ctx: &mut ClifLoweringCtx<'_>,
    expr: &ast::Expr,
    base: &ast::Expr,
    field: &str,
    locals: &mut HashMap<String, LocalBinding>,
    next_var: &mut usize,
) -> Result<ClifValue> {
    if let Some(value) =
        resolve_native_global_const_i32_expr(expr, ctx.current_namespace, ctx.globals)
    {
        return Ok(ClifValue {
            value: builder.ins().iconst(default_int_clif_type(), value as i64),
            ty: default_int_clif_type(),
        });
    }
    if let Some(field_expr) = resolve_field_expr(base, field) {
        return clif_emit_expr(builder, ctx, &field_expr, locals, next_var);
    }
    if !matches!(base, ast::Expr::Ident(_)) {
        if let Some(ast::Type::Named { name, .. }) = native_expr_type(
            base,
            &|name| clif_local_type(ctx, name).cloned(),
            &|name| {
                ctx.function_signatures
                    .get(name)
                    .and_then(|sig| sig.ast_return_type.clone())
            },
            ctx.struct_defs,
        ) {
            if let Some(definition) = ctx.struct_defs.get(&name) {
                if let Some((index, item)) = definition
                    .fields
                    .iter()
                    .enumerate()
                    .find(|(_, item)| item.name == field)
                {
                    let ty = ast_signature_type_to_clif_type(&item.ty)
                        .ok_or_else(|| anyhow!("unsupported native field type `{}`", item.ty))?;
                    let handle = clif_emit_expr(builder, ctx, base, locals, next_var)?;
                    return clif_emit_aggregate_get(builder, ctx, handle, index, ty);
                }
            }
        }
    }
    if let Some(task_ref_name) = expr_task_ref_name(expr) {
        if let Some(task_ref) = ctx.task_ref_ids.get(&task_ref_name).copied() {
            return Ok(ClifValue {
                value: builder
                    .ins()
                    .iconst(default_int_clif_type(), task_ref as i64),
                ty: default_int_clif_type(),
            });
        }
    }
    Ok(if let ast::Expr::Ident(name) = base {
        if let Some(binding) = locals.get(&format!("{name}.{field}")).copied() {
            ClifValue {
                value: builder.use_var(binding.var),
                ty: binding.ty,
            }
        } else if let Some(binding) = ctx.aggregate_bindings.get(name).cloned() {
            if let Some(item) = binding.items.get(field) {
                let handle = clif_emit_expr(builder, ctx, base, locals, next_var)?;
                return clif_emit_aggregate_get(builder, ctx, handle, item.index, item.ty);
            } else {
                clif_emit_expr(builder, ctx, base, locals, next_var)?
            }
        } else if let Some(item) = clif_struct_field_binding_for_local(name, field, ctx) {
            let handle = clif_emit_expr(builder, ctx, base, locals, next_var)?;
            return clif_emit_aggregate_get(builder, ctx, handle, item.index, item.ty);
        } else {
            clif_emit_expr(builder, ctx, base, locals, next_var)?
        }
    } else {
        clif_emit_expr(builder, ctx, base, locals, next_var)?
    })
}

pub(super) fn clif_emit_index_expr(
    builder: &mut FunctionBuilder,
    ctx: &mut ClifLoweringCtx<'_>,
    base: &ast::Expr,
    index: &ast::Expr,
    locals: &mut HashMap<String, LocalBinding>,
    next_var: &mut usize,
) -> Result<ClifValue> {
    let mut base = base;
    while let ast::Expr::Group(inner) = base {
        base = inner;
    }
    // Caller-owned storage outlives evaluation of the index and subsequent load.
    let computed_array = if !matches!(base, ast::Expr::Ident(_)) {
        native_expr_type(
            base,
            &|name| clif_local_type(ctx, name).cloned(),
            &|name| {
                ctx.function_signatures
                    .get(name)
                    .and_then(|sig| sig.ast_return_type.clone())
            },
            ctx.struct_defs,
        )
        .and_then(|ty| clif_array_abi_from_type(&ty))
    } else {
        None
    };
    let computed_pointer = if let Some(abi) = computed_array {
        let slot = clif_create_stack_slot_for_array_abi(builder, abi);
        let pointer = builder.ins().stack_addr(pointer_sized_clif_type(), slot, 0);
        clif_emit_array_expr_to_ptr(builder, ctx, base, pointer, abi, locals, next_var)?;
        Some(pointer)
    } else {
        None
    };
    let raw_index = clif_emit_expr(builder, ctx, index, locals, next_var)?;
    let wide_index = cast_clif_value(builder, raw_index, types::I64)?;
    let index_value = cast_clif_value(builder, wide_index, default_int_clif_type())?;
    if let (Some(abi), Some(pointer)) = (computed_array, computed_pointer) {
        clif_check_array_index(builder, wide_index, abi.len)?;
        let offset = builder
            .ins()
            .imul_imm(wide_index.value, i64::from(abi.element_stride));
        let address = builder.ins().iadd(pointer, offset);
        let loaded = builder
            .ins()
            .load(abi.element_ty, MemFlags::new(), address, 0);
        return Ok(ClifValue {
            value: loaded,
            ty: abi.element_ty,
        });
    }
    if let Some(kind) = clif_vec_element_type(base, ctx) {
        let helper_name = match kind {
            "f32" => NATIVE_VEC_GET_F32,
            "i32" => NATIVE_VEC_GET_I32,
            "u32" => NATIVE_VEC_GET_U32,
            _ => unreachable!("unsupported native vec element kind"),
        };
        let helper_id = ctx.function_ids.get(helper_name).copied().ok_or_else(|| {
            anyhow!("missing native helper signature metadata for `{helper_name}`")
        })?;
        let helper_sig = ctx.function_signatures.get(helper_name).ok_or_else(|| {
            anyhow!("missing native helper signature metadata for `{helper_name}`")
        })?;
        let base_handle = clif_emit_expr(builder, ctx, base, locals, next_var)?;
        let base_handle = cast_clif_value(builder, base_handle, pointer_sized_clif_type())?;
        let func_ref = ctx.module.declare_func_in_func(helper_id, builder.func);
        let call = builder
            .ins()
            .call(func_ref, &[base_handle.value, index_value.value]);
        let value = builder.inst_results(call)[0];
        return Ok(ClifValue {
            value,
            ty: helper_sig.ret.unwrap_or(default_int_clif_type()),
        });
    }
    if let Some(element_ty) = clif_ptr_element_type(base, ctx) {
        let base_ptr = clif_emit_expr(builder, ctx, base, locals, next_var)?;
        let base_ptr = cast_clif_value(builder, base_ptr, pointer_sized_clif_type())?;
        let idx_ptr = if pointer_sized_clif_type() == index_value.ty {
            index_value.value
        } else {
            builder
                .ins()
                .uextend(pointer_sized_clif_type(), index_value.value)
        };
        let bytes = u32::from(element_ty.bytes());
        let addr = if bytes == 1 {
            builder.ins().iadd(base_ptr.value, idx_ptr)
        } else {
            let byte_offset = builder.ins().imul_imm(idx_ptr, i64::from(bytes));
            builder.ins().iadd(base_ptr.value, byte_offset)
        };
        let loaded = builder.ins().load(element_ty, MemFlags::new(), addr, 0);
        return Ok(ClifValue {
            value: loaded,
            ty: element_ty,
        });
    }
    if let ast::Expr::Ident(name) = base {
        if let Some(binding) = ctx.array_bindings.get(name).cloned() {
            clif_check_array_index(builder, wide_index, binding.len)?;
            let ptr = builder
                .ins()
                .stack_addr(pointer_sized_clif_type(), binding.stack_slot, 0);
            let offset = builder
                .ins()
                .imul_imm(wide_index.value, i64::from(binding.element_stride));
            let addr = builder.ins().iadd(ptr, offset);
            let loaded = builder
                .ins()
                .load(binding.element_ty, MemFlags::new(), addr, 0);
            return Ok(ClifValue {
                value: loaded,
                ty: binding.element_ty,
            });
        }
        if let Some(ast::Type::Array { elem, len }) = clif_local_type(ctx, name).cloned() {
            if let Some(binding) = locals.get(name).copied() {
                clif_check_array_index(builder, wide_index, len)?;
                let element_ty = ast_signature_type_to_clif_type(&elem)
                    .ok_or_else(|| anyhow!("unsupported array element type"))?;
                let ptr = builder.use_var(binding.var);
                let offset = builder
                    .ins()
                    .imul_imm(wide_index.value, i64::from(element_ty.bytes()));
                let addr = builder.ins().iadd(ptr, offset);
                let loaded = builder.ins().load(element_ty, MemFlags::new(), addr, 0);
                return Ok(ClifValue {
                    value: loaded,
                    ty: element_ty,
                });
            }
        }
    }
    bail!("native backend cannot lower indexed expression base `{base:?}`")
}
