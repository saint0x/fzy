use super::*;
use std::collections::HashMap;

pub(super) fn add_methods(
    module: &ast::Module,
    declarations: &[parser::IdentifierLexeme],
    decls: &mut Vec<SemanticDecl>,
    types: &mut Vec<Option<ast::Type>>,
    scopes: &mut [Scope],
) {
    let mut positions = BTreeMap::<String, VecDeque<&parser::IdentifierLexeme>>::new();
    for token in declarations {
        positions
            .entry(token.name.clone())
            .or_default()
            .push_back(token);
    }
    let mut defaults = BTreeMap::new();
    for item in &module.items {
        match item {
            ast::Item::Function(function) => {
                positions
                    .get_mut(&function.name)
                    .and_then(VecDeque::pop_front);
            }
            ast::Item::Trait(definition) => {
                for method in &definition.methods {
                    let position = positions
                        .get_mut(&method.name)
                        .and_then(VecDeque::pop_front);
                    if let Some(position) = position {
                        let mut function = method.as_function();
                        function.name = format!("{}.{}", definition.name, method.name);
                        add(
                            &function,
                            position,
                            Some(format!("{}.{}", definition.name, method.name)),
                            Some(definition.name.clone()),
                            decls,
                            types,
                            scopes,
                        );
                        if method.body.is_some() {
                            defaults
                                .insert((definition.name.clone(), method.name.clone()), position);
                        }
                    }
                }
            }
            ast::Item::Impl(item) => {
                for method in &item.methods {
                    if let Some(position) = positions
                        .get_mut(&method.name)
                        .and_then(VecDeque::pop_front)
                    {
                        let function = contextual_method(method.clone(), item);
                        add(
                            &function,
                            position,
                            item.trait_name
                                .as_ref()
                                .map(|name| format!("{name}.{}", method.name)),
                            Some(item.for_type.to_string()),
                            decls,
                            types,
                            scopes,
                        );
                    }
                }
            }
            _ => {}
        }
    }
    for item in &module.items {
        let ast::Item::Impl(item) = item else {
            continue;
        };
        let Some(trait_name) = &item.trait_name else {
            continue;
        };
        let Some(definition) = module.items.iter().find_map(|item| match item {
            ast::Item::Trait(definition) if &definition.name == trait_name => Some(definition),
            _ => None,
        }) else {
            continue;
        };
        for method in &definition.methods {
            if item.methods.iter().any(|found| found.name == method.name) {
                continue;
            }
            if let Some(position) = defaults.get(&(trait_name.clone(), method.name.clone())) {
                let function = contextual_method(method.as_function(), item);
                add(
                    &function,
                    position,
                    Some(format!("{trait_name}.{}", method.name)),
                    None,
                    decls,
                    types,
                    scopes,
                );
            }
        }
    }
}

fn contextual_method(mut function: ast::Function, implementation: &ast::Impl) -> ast::Function {
    let associated = implementation
        .associated_types
        .iter()
        .cloned()
        .collect::<HashMap<_, _>>();
    for param in &mut function.params {
        param.ty = hir::resolve_impl_context_type(&param.ty, &implementation.for_type, &associated);
    }
    function.return_type = hir::resolve_impl_context_type(
        &function.return_type,
        &implementation.for_type,
        &associated,
    );
    function.name = format!("{}.{}", implementation.for_type, function.name);
    function
}

fn add(
    function: &ast::Function,
    position: &parser::IdentifierLexeme,
    rename_family: Option<String>,
    method_receiver: Option<String>,
    decls: &mut Vec<SemanticDecl>,
    types: &mut Vec<Option<ast::Type>>,
    scopes: &mut [Scope],
) {
    let id = decls.len();
    let ty = ast::Type::Function {
        params: function
            .params
            .iter()
            .map(|param| param.ty.clone())
            .collect(),
        ret: Box::new(function.return_type.clone()),
    };
    decls.push(SemanticDecl {
        rename_family,
        method_receiver,
        name: function.name.clone(),
        kind: "function".into(),
        detail: function_detail(function),
        ty: Some(ty.to_string()),
        line: position.line,
        col: position.col,
        len: position.len,
        scope_id: 0,
        signature: Some(FunctionSignature {
            generics: function
                .generics
                .iter()
                .map(|item| item.name.clone())
                .collect(),
            params: function
                .params
                .iter()
                .map(|param| SignatureParam {
                    name: param.name.clone(),
                    ty: Some(param.ty.to_string()),
                })
                .collect(),
            return_type: Some(function.return_type.to_string()),
        }),
    });
    types.push(Some(ty));
    scopes[0].declared.push(id);
}

pub(super) fn reference_name(file: &SemanticFile, reference: &core_surface::SourceName) -> String {
    if let Some(tail) = reference.name.strip_prefix("Self.") {
        if let Some(method) = file
            .decls
            .iter()
            .filter(|decl| {
                decl.kind == "function"
                    && decl.method_receiver.is_some()
                    && (decl.line, decl.col) <= (reference.line, reference.col)
            })
            .max_by_key(|decl| (decl.line, decl.col))
        {
            return format!("{}.{tail}", method.method_receiver.as_ref().unwrap());
        }
    }
    reference.name.clone()
}

pub(super) fn type_args_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (offset, byte) in bytes[start..].iter().enumerate() {
        match byte {
            b'<' => depth += 1,
            b'>' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    let mut end = start + offset + 1;
                    while bytes.get(end).is_some_and(u8::is_ascii_whitespace) {
                        end += 1;
                    }
                    return (bytes.get(end) == Some(&b'(')).then_some(end);
                }
            }
            b';' | b'{' | b'}' => return None,
            _ => {}
        }
    }
    None
}

#[cfg(test)]
#[path = "trait_surface_tests.rs"]
mod tests;

pub(super) fn rename_on_disk(paths: &[PathBuf], from: &str, to: &str) -> Result<RenameSummary> {
    let mut workspace = WorkspaceState::default();
    for path in paths {
        workspace.docs.insert(
            path_to_uri(path),
            Document {
                path: path.clone(),
                version: 1,
                text: std::fs::read_to_string(path)?,
            },
        );
    }
    let semantics = workspace_semantics(&workspace, None)?;
    let target = semantics
        .files
        .iter()
        .filter(|file| !file.read_only)
        .find_map(|file| {
            file.decls
                .iter()
                .find(|decl| decl.name == from)
                .map(|decl| (path_to_uri(&file.path), decl.line, decl.col))
        })
        .ok_or_else(|| anyhow!("method `{from}` not found"))?;
    let edits = lsp_rename(
        &workspace,
        &json!({"textDocument": {"uri": target.0}, "position": {"line": target.1, "character": target.2}, "newName": to}),
    )?;
    let mut files = Vec::new();
    let mut replacements = 0;
    if let Some(changes) = edits["changes"].as_object() {
        for (uri, edits) in changes {
            let doc = workspace_doc(&workspace, uri)?;
            let mut rows = doc
                .text
                .split_inclusive('\n')
                .map(str::to_string)
                .collect::<Vec<_>>();
            let mut edits = edits
                .as_array()
                .ok_or_else(|| anyhow!("invalid rename edits"))?
                .clone();
            edits.sort_by_key(|edit| {
                (
                    edit["range"]["start"]["line"].as_u64(),
                    edit["range"]["start"]["character"].as_u64(),
                )
            });
            replacements += edits.len();
            for edit in edits.into_iter().rev() {
                let line = edit["range"]["start"]["line"].as_u64().unwrap() as usize;
                let start = edit["range"]["start"]["character"].as_u64().unwrap() as usize;
                let end = edit["range"]["end"]["character"].as_u64().unwrap() as usize;
                rows[line].replace_range(start..end, to);
            }
            std::fs::write(&doc.path, rows.concat())?;
            files.push(doc.path.display().to_string());
        }
    }
    Ok(RenameSummary {
        from: from.into(),
        to: to.into(),
        files,
        replacements,
    })
}
