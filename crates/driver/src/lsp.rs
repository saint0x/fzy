use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};

#[path = "lsp/core_surface.rs"]
mod core_surface;
#[path = "lsp/trait_surface.rs"]
mod trait_surface;

use crate::command::{resolve_diagnostic_explain, LSP_DIAGNOSTIC_DATA_SCHEMA_VERSION};
use crate::pipeline::{
    parse_program, parse_program_with_root_source, verify_file, verify_file_with_root_source,
};

#[derive(Debug, Clone, Serialize)]
pub struct LspSymbol {
    pub symbol: String,
    pub kind: String,
    pub file: String,
    pub line: usize,
    pub col: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RenameSummary {
    pub from: String,
    pub to: String,
    pub replacements: usize,
    pub files: Vec<String>,
}

#[derive(Debug, Clone)]
struct Document {
    path: PathBuf,
    version: i64,
    text: String,
}

#[derive(Debug, Clone)]
struct SymbolOccurrence {
    name: String,
    kind: String,
    line: usize,
    col: usize,
    detail: String,
}

#[derive(Debug, Default)]
struct WorkspaceState {
    root: Option<PathBuf>,
    docs: BTreeMap<String, Document>,
    semantics_cache: RefCell<Option<CachedWorkspaceSemantics>>,
    shutting_down: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DocCacheKey {
    path: PathBuf,
    version: i64,
}

#[derive(Debug, Clone)]
struct CachedWorkspaceSemantics {
    docs: Vec<DocCacheKey>,
    seed: Option<PathBuf>,
    semantics: Arc<WorkspaceSemantics>,
}

#[derive(Debug, Clone)]
struct IdentifierToken {
    line: usize,
    col: usize,
    len: usize,
}

#[derive(Debug, Clone)]
struct Scope {
    parent: Option<usize>,
    end_line: usize,
    end_col: usize,
    declared: Vec<usize>,
}

#[derive(Debug, Clone)]
struct SignatureParam {
    name: String,
    ty: Option<String>,
}

#[derive(Debug, Clone)]
struct FunctionSignature {
    generics: Vec<String>,
    params: Vec<SignatureParam>,
    return_type: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeclKeywordKind {
    Function,
    Struct,
    Enum,
    Trait,
    Let,
}

#[derive(Debug, Clone)]
struct SemanticDecl {
    rename_family: Option<String>,
    method_receiver: Option<String>,
    name: String,
    kind: String,
    detail: String,
    ty: Option<String>,
    line: usize,
    col: usize,
    len: usize,
    scope_id: usize,
    signature: Option<FunctionSignature>,
}

struct DeclInfo {
    name: String,
    kind: String,
    detail: String,
    ty: Option<ast::Type>,
    signature: Option<FunctionSignature>,
}

fn function_detail(function: &ast::Function) -> String {
    let mut detail = String::new();
    if function.is_pub {
        detail.push_str("pub ");
    }
    if function.is_pubext {
        detail.push_str("pubext ");
    }
    if function.is_extern {
        if let Some(abi) = &function.abi {
            detail.push_str(abi);
            detail.push(' ');
        } else {
            detail.push_str("extern ");
        }
    }
    if function.is_async {
        detail.push_str("async ");
    }
    if function.is_unsafe {
        detail.push_str("unsafe ");
    }
    detail.push_str(function.execution_space.as_str());
    detail.push_str(" fn ");
    detail.push_str(&function.name);
    if !function.generics.is_empty() {
        detail.push_str(&format!(
            "<{}>",
            function
                .generics
                .iter()
                .map(|item| if item.bounds.is_empty() {
                    item.name.clone()
                } else {
                    format!("{}: {}", item.name, item.bounds.join(" + "))
                })
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    detail.push('(');
    detail.push_str(
        &function
            .params
            .iter()
            .map(|param| format!("{}: {}", param.name, param.ty))
            .collect::<Vec<_>>()
            .join(", "),
    );
    detail.push_str(") -> ");
    detail.push_str(&function.return_type.to_string());
    detail
}

fn signature_label_for_decl(decl: &SemanticDecl) -> String {
    let Some(signature) = &decl.signature else {
        return decl.detail.clone();
    };
    let prefix = decl
        .detail
        .split_once(" fn ")
        .map(|(head, _)| head)
        .unwrap_or("host");
    format!(
        "{} fn {}({}){}",
        prefix,
        format!(
            "{}{}",
            decl.name,
            if signature.generics.is_empty() {
                String::new()
            } else {
                format!("<{}>", signature.generics.join(", "))
            }
        ),
        signature
            .params
            .iter()
            .map(|param| match &param.ty {
                Some(ty) => format!("{}: {}", param.name, ty),
                None => param.name.clone(),
            })
            .collect::<Vec<_>>()
            .join(", "),
        signature
            .return_type
            .as_ref()
            .map(|ty| format!(" -> {ty}"))
            .unwrap_or_default()
    )
}

#[derive(Debug, Clone)]
struct SemanticRef {
    decl_id: usize,
    line: usize,
    col: usize,
    len: usize,
}

#[derive(Debug, Clone)]
struct SemanticFile {
    path: PathBuf,
    read_only: bool,
    source_names: Vec<core_surface::SourceName>,
    decls: Vec<SemanticDecl>,
    refs: Vec<SemanticRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct GlobalDeclId {
    file_idx: usize,
    decl_idx: usize,
}

#[derive(Debug, Clone)]
struct WorkspaceSemantics {
    files: Vec<SemanticFile>,
}

fn build_workspace_semantics(
    ws: &WorkspaceState,
    seed_path: Option<&Path>,
) -> Result<WorkspaceSemantics> {
    let mut docs = workspace_semantic_docs(ws, seed_path)?;
    docs.sort_by_key(|doc| doc.path.clone());
    let mut files = Vec::new();
    for doc in docs {
        files.push(build_semantic_file(&doc.path, &doc.text));
    }
    files.extend(core_surface::semantic_files()?);
    Ok(WorkspaceSemantics { files })
}

fn workspace_semantics(
    ws: &WorkspaceState,
    seed_uri: Option<&str>,
) -> Result<Arc<WorkspaceSemantics>> {
    let seed = seed_uri.and_then(uri_to_path);
    if ws.docs.is_empty() {
        return build_workspace_semantics(ws, seed.as_deref()).map(Arc::new);
    }
    let mut docs = ws
        .docs
        .values()
        .filter(|doc| is_supported_lsp_path(&doc.path))
        .map(|doc| DocCacheKey {
            path: doc.path.clone(),
            version: doc.version,
        })
        .collect::<Vec<_>>();
    docs.sort();
    if let Some(cached) = ws.semantics_cache.borrow().as_ref() {
        if cached.docs == docs && cached.seed == seed {
            return Ok(Arc::clone(&cached.semantics));
        }
    }
    let semantics = Arc::new(build_workspace_semantics(ws, seed.as_deref())?);
    *ws.semantics_cache.borrow_mut() = Some(CachedWorkspaceSemantics {
        docs,
        seed,
        semantics: Arc::clone(&semantics),
    });
    Ok(semantics)
}

fn workspace_semantic_docs(ws: &WorkspaceState, seed_path: Option<&Path>) -> Result<Vec<Document>> {
    if let Some(seed_path) = seed_path {
        if let Some(project_docs) = project_semantic_docs(ws, seed_path)? {
            return Ok(project_docs);
        }
    }
    all_workspace_docs(ws)
}

fn project_semantic_docs(ws: &WorkspaceState, seed_path: &Path) -> Result<Option<Vec<Document>>> {
    let overlays = open_doc_overlays(ws);
    let seed_canonical = canonical_lsp_path(seed_path);
    let parsed = if let Some(seed_doc) = seed_canonical.as_ref().and_then(|path| overlays.get(path))
    {
        parse_program_with_root_source(&seed_doc.path, Some(&seed_doc.text))
    } else {
        parse_program(seed_path)
    };
    let parsed = match parsed {
        Ok(parsed) => parsed,
        Err(_) => return Ok(None),
    };

    let mut docs = BTreeMap::<PathBuf, Document>::new();
    for (module_path, source) in parsed.module_sources() {
        let key = canonical_lsp_path(module_path).unwrap_or_else(|| module_path.to_path_buf());
        let doc = overlays.get(&key).cloned().unwrap_or_else(|| Document {
            path: module_path.to_path_buf(),
            version: 0,
            text: source.to_string(),
        });
        docs.insert(doc.path.clone(), doc);
    }
    Ok(Some(docs.into_values().collect()))
}

fn open_doc_overlays(ws: &WorkspaceState) -> BTreeMap<PathBuf, Document> {
    ws.docs
        .values()
        .filter(|doc| is_supported_lsp_path(&doc.path))
        .filter_map(|doc| canonical_lsp_path(&doc.path).map(|path| (path, doc.clone())))
        .collect()
}

fn canonical_lsp_path(path: &Path) -> Option<PathBuf> {
    path.canonicalize().ok()
}

fn build_semantic_file(path: &Path, text: &str) -> SemanticFile {
    let module_name = path
        .file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or("module");
    let analysis = parser::analyze_module(text, module_name);
    let mut positions = BTreeMap::<String, VecDeque<IdentifierToken>>::new();
    for token in analysis.identifiers {
        positions
            .entry(token.name.clone())
            .or_default()
            .push_back(IdentifierToken {
                line: token.line,
                col: token.col,
                len: token.len,
            });
    }

    let mut scopes = vec![Scope {
        parent: None,
        end_line: usize::MAX,
        end_col: usize::MAX,
        declared: Vec::new(),
    }];
    let mut decls = Vec::<SemanticDecl>::new();
    let mut decl_types = Vec::<Option<ast::Type>>::new();
    let mut refs = Vec::<SemanticRef>::new();

    let ast = analysis.module;

    if let Some(module) = ast {
        for item in &module.items {
            match item {
                ast::Item::Function(function) => {
                    let signature = FunctionSignature {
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
                    };
                    declare_symbol(
                        &mut decls,
                        &mut decl_types,
                        &mut scopes,
                        &mut positions,
                        0,
                        DeclInfo {
                            name: function.name.clone(),
                            kind: "function".to_string(),
                            detail: function_detail(function),
                            ty: Some(ast::Type::Function {
                                params: function
                                    .params
                                    .iter()
                                    .map(|param| param.ty.clone())
                                    .collect(),
                                ret: Box::new(function.return_type.clone()),
                            }),
                            signature: Some(signature.clone()),
                        },
                    );

                    let fn_scope = push_scope(&mut scopes, 0, 0, 0);
                    for param in &function.params {
                        declare_symbol(
                            &mut decls,
                            &mut decl_types,
                            &mut scopes,
                            &mut positions,
                            fn_scope,
                            DeclInfo {
                                name: param.name.clone(),
                                kind: "parameter".to_string(),
                                detail: format!("{}: {}", param.name, param.ty),
                                ty: Some(param.ty.clone()),
                                signature: None,
                            },
                        );
                    }
                    for stmt in &function.body {
                        collect_stmt_semantics(
                            stmt,
                            fn_scope,
                            &mut scopes,
                            &mut decls,
                            &mut decl_types,
                            &mut refs,
                            &mut positions,
                        );
                    }
                }
                ast::Item::Const(item) => {
                    declare_symbol(
                        &mut decls,
                        &mut decl_types,
                        &mut scopes,
                        &mut positions,
                        0,
                        DeclInfo {
                            name: item.name.clone(),
                            kind: "const".to_string(),
                            detail: format!("const {}: {}", item.name, item.ty),
                            ty: Some(item.ty.clone()),
                            signature: None,
                        },
                    );
                }
                ast::Item::Static(item) => {
                    declare_symbol(
                        &mut decls,
                        &mut decl_types,
                        &mut scopes,
                        &mut positions,
                        0,
                        DeclInfo {
                            name: item.name.clone(),
                            kind: "static".to_string(),
                            detail: format!("static {}: {}", item.name, item.ty),
                            ty: Some(item.ty.clone()),
                            signature: None,
                        },
                    );
                }
                ast::Item::Struct(item) => {
                    declare_symbol(
                        &mut decls,
                        &mut decl_types,
                        &mut scopes,
                        &mut positions,
                        0,
                        DeclInfo {
                            name: item.name.clone(),
                            kind: "struct".to_string(),
                            detail: format!("struct {}", item.name),
                            ty: None,
                            signature: None,
                        },
                    );
                }
                ast::Item::Enum(item) => {
                    declare_symbol(
                        &mut decls,
                        &mut decl_types,
                        &mut scopes,
                        &mut positions,
                        0,
                        DeclInfo {
                            name: item.name.clone(),
                            kind: "enum".to_string(),
                            detail: format!("enum {}", item.name),
                            ty: None,
                            signature: None,
                        },
                    );
                }
                ast::Item::Trait(item) => {
                    declare_symbol(
                        &mut decls,
                        &mut decl_types,
                        &mut scopes,
                        &mut positions,
                        0,
                        DeclInfo {
                            name: item.name.clone(),
                            kind: "trait".to_string(),
                            detail: format!("trait {}", item.name),
                            ty: None,
                            signature: None,
                        },
                    );
                }
                ast::Item::Test(test) => {
                    declare_symbol(
                        &mut decls,
                        &mut decl_types,
                        &mut scopes,
                        &mut positions,
                        0,
                        DeclInfo {
                            name: test.name.clone(),
                            kind: "test".to_string(),
                            detail: format!("test \"{}\"", test.name),
                            ty: None,
                            signature: None,
                        },
                    );
                }
                ast::Item::Impl(_) => {}
                ast::Item::TypeAlias(item) => {
                    declare_symbol(
                        &mut decls,
                        &mut decl_types,
                        &mut scopes,
                        &mut positions,
                        0,
                        DeclInfo {
                            name: item.name.clone(),
                            kind: "type".to_string(),
                            detail: format!("type {} = {}", item.name, item.ty),
                            ty: Some(item.ty.clone()),
                            signature: None,
                        },
                    );
                }
                ast::Item::NewType(item) => {
                    declare_symbol(
                        &mut decls,
                        &mut decl_types,
                        &mut scopes,
                        &mut positions,
                        0,
                        DeclInfo {
                            name: item.name.clone(),
                            kind: "newtype".to_string(),
                            detail: if item.transparent {
                                format!(
                                    "newtype {}({}) #[repr(transparent)]",
                                    item.name, item.inner
                                )
                            } else {
                                format!("newtype {}({})", item.name, item.inner)
                            },
                            ty: Some(item.inner.clone()),
                            signature: None,
                        },
                    );
                }
            }
        }
        trait_surface::add_methods(
            &module,
            &analysis.function_declarations,
            &mut decls,
            &mut decl_types,
            &mut scopes,
        );
    }

    scopes[0].end_line = text.lines().count().saturating_add(1);
    scopes[0].end_col = 0;
    SemanticFile {
        path: path.to_path_buf(),
        read_only: false,
        source_names: core_surface::source_names(text),
        decls,
        refs,
    }
}

fn push_scope(
    scopes: &mut Vec<Scope>,
    parent: usize,
    _start_line: usize,
    _start_col: usize,
) -> usize {
    scopes.push(Scope {
        parent: Some(parent),
        end_line: usize::MAX,
        end_col: usize::MAX,
        declared: Vec::new(),
    });
    scopes.len() - 1
}

fn declare_symbol(
    decls: &mut Vec<SemanticDecl>,
    decl_types: &mut Vec<Option<ast::Type>>,
    scopes: &mut [Scope],
    positions: &mut BTreeMap<String, VecDeque<IdentifierToken>>,
    scope_id: usize,
    info: DeclInfo,
) -> usize {
    let (line, col, len) =
        pop_symbol_position(positions, &info.name).unwrap_or((0, 0, info.name.len()));
    let id = decls.len();
    let ty = info.ty.clone();
    decls.push(SemanticDecl {
        rename_family: None,
        method_receiver: None,
        name: info.name,
        kind: info.kind,
        detail: info.detail,
        ty: ty.as_ref().map(std::string::ToString::to_string),
        line,
        col,
        len,
        scope_id,
        signature: info.signature,
    });
    decl_types.push(ty);
    if let Some(scope) = scopes.get_mut(scope_id) {
        scope.declared.push(id);
    }
    id
}

fn pop_symbol_position(
    positions: &mut BTreeMap<String, VecDeque<IdentifierToken>>,
    name: &str,
) -> Option<(usize, usize, usize)> {
    let token = positions.get_mut(name)?.pop_front()?;
    Some((token.line, token.col, token.len))
}

fn collect_stmt_semantics(
    stmt: &ast::Stmt,
    scope_id: usize,
    scopes: &mut Vec<Scope>,
    decls: &mut Vec<SemanticDecl>,
    decl_types: &mut Vec<Option<ast::Type>>,
    refs: &mut Vec<SemanticRef>,
    positions: &mut BTreeMap<String, VecDeque<IdentifierToken>>,
) {
    match stmt {
        ast::Stmt::Let {
            name, ty, value, ..
        } => {
            collect_expr_semantics(value, scope_id, scopes, decls, refs, positions);
            let inferred = ty
                .clone()
                .or_else(|| infer_expr_type(value, scope_id, scopes, decls, decl_types));
            let _ = declare_symbol(
                decls,
                decl_types,
                scopes,
                positions,
                scope_id,
                DeclInfo {
                    name: name.clone(),
                    kind: "variable".to_string(),
                    detail: format!("let {name}"),
                    ty: inferred,
                    signature: None,
                },
            );
        }
        ast::Stmt::LetPattern {
            pattern, ty, value, ..
        } => {
            collect_expr_semantics(value, scope_id, scopes, decls, refs, positions);
            let inferred_binding_ty = infer_expr_type(value, scope_id, scopes, decls, decl_types);
            let binding_ty = ty.as_ref().or(inferred_binding_ty.as_ref());
            collect_pattern_bindings(
                pattern, scope_id, scopes, decls, decl_types, positions, binding_ty,
            );
        }
        ast::Stmt::Assign { target, value } => {
            collect_expr_semantics(value, scope_id, scopes, decls, refs, positions);
            resolve_reference(target, scope_id, scopes, decls, refs, positions);
        }
        ast::Stmt::CompoundAssign { target, value, .. } => {
            collect_expr_semantics(value, scope_id, scopes, decls, refs, positions);
            resolve_reference(target, scope_id, scopes, decls, refs, positions);
        }
        ast::Stmt::If {
            condition,
            then_body,
            else_body,
        } => {
            collect_expr_semantics(condition, scope_id, scopes, decls, refs, positions);
            let then_scope = push_scope(scopes, scope_id, 0, 0);
            for nested in then_body {
                collect_stmt_semantics(
                    nested, then_scope, scopes, decls, decl_types, refs, positions,
                );
            }
            let else_scope = push_scope(scopes, scope_id, 0, 0);
            for nested in else_body {
                collect_stmt_semantics(
                    nested, else_scope, scopes, decls, decl_types, refs, positions,
                );
            }
        }
        ast::Stmt::While { condition, body } => {
            collect_expr_semantics(condition, scope_id, scopes, decls, refs, positions);
            let loop_scope = push_scope(scopes, scope_id, 0, 0);
            for nested in body {
                collect_stmt_semantics(
                    nested, loop_scope, scopes, decls, decl_types, refs, positions,
                );
            }
        }
        ast::Stmt::For {
            init,
            condition,
            step,
            body,
        } => {
            let for_scope = push_scope(scopes, scope_id, 0, 0);
            if let Some(init) = init {
                collect_stmt_semantics(init, for_scope, scopes, decls, decl_types, refs, positions);
            }
            if let Some(condition) = condition {
                collect_expr_semantics(condition, for_scope, scopes, decls, refs, positions);
            }
            if let Some(step) = step {
                collect_stmt_semantics(step, for_scope, scopes, decls, decl_types, refs, positions);
            }
            for nested in body {
                collect_stmt_semantics(
                    nested, for_scope, scopes, decls, decl_types, refs, positions,
                );
            }
        }
        ast::Stmt::ForIn {
            binding,
            iterable,
            body,
        } => {
            collect_expr_semantics(iterable, scope_id, scopes, decls, refs, positions);
            let loop_scope = push_scope(scopes, scope_id, 0, 0);
            let inferred_binding_ty =
                infer_expr_type(iterable, scope_id, scopes, decls, decl_types)
                    .as_ref()
                    .and_then(iterable_item_type);
            let _ = declare_symbol(
                decls,
                decl_types,
                scopes,
                positions,
                loop_scope,
                DeclInfo {
                    name: binding.clone(),
                    kind: "variable".to_string(),
                    detail: format!("for {binding} in ..."),
                    ty: inferred_binding_ty,
                    signature: None,
                },
            );
            for nested in body {
                collect_stmt_semantics(
                    nested, loop_scope, scopes, decls, decl_types, refs, positions,
                );
            }
        }
        ast::Stmt::Loop { body } => {
            let loop_scope = push_scope(scopes, scope_id, 0, 0);
            for nested in body {
                collect_stmt_semantics(
                    nested, loop_scope, scopes, decls, decl_types, refs, positions,
                );
            }
        }
        ast::Stmt::Defer(expr)
        | ast::Stmt::Requires(expr)
        | ast::Stmt::Ensures(expr)
        | ast::Stmt::Expr(expr) => {
            collect_expr_semantics(expr, scope_id, scopes, decls, refs, positions);
        }
        ast::Stmt::Return(expr) => {
            if let Some(expr) = expr {
                collect_expr_semantics(expr, scope_id, scopes, decls, refs, positions);
            }
        }
        ast::Stmt::Match { scrutinee, arms } => {
            collect_expr_semantics(scrutinee, scope_id, scopes, decls, refs, positions);
            let scrutinee_ty = infer_expr_type(scrutinee, scope_id, scopes, decls, decl_types);
            for arm in arms {
                let arm_scope = push_scope(scopes, scope_id, 0, 0);
                collect_pattern_bindings(
                    &arm.pattern,
                    arm_scope,
                    scopes,
                    decls,
                    decl_types,
                    positions,
                    scrutinee_ty.as_ref(),
                );
                if let Some(guard) = &arm.guard {
                    collect_expr_semantics(guard, arm_scope, scopes, decls, refs, positions);
                }
                collect_expr_semantics(&arm.value, arm_scope, scopes, decls, refs, positions);
            }
        }
        ast::Stmt::Break(_) | ast::Stmt::Continue => {}
    }
}

fn collect_pattern_bindings(
    pattern: &ast::Pattern,
    scope_id: usize,
    scopes: &mut [Scope],
    decls: &mut Vec<SemanticDecl>,
    decl_types: &mut Vec<Option<ast::Type>>,
    positions: &mut BTreeMap<String, VecDeque<IdentifierToken>>,
    binding_ty: Option<&ast::Type>,
) {
    match pattern {
        ast::Pattern::Ident(name) => {
            let _ = declare_symbol(
                decls,
                decl_types,
                scopes,
                positions,
                scope_id,
                DeclInfo {
                    name: name.clone(),
                    kind: "variable".to_string(),
                    detail: format!("match {name}"),
                    ty: binding_ty.cloned(),
                    signature: None,
                },
            );
        }
        ast::Pattern::Variant { bindings, .. } => {
            for binding in bindings {
                let _ = declare_symbol(
                    decls,
                    decl_types,
                    scopes,
                    positions,
                    scope_id,
                    DeclInfo {
                        name: binding.clone(),
                        kind: "variable".to_string(),
                        detail: format!("match {binding}"),
                        ty: binding_ty.cloned(),
                        signature: None,
                    },
                );
            }
        }
        ast::Pattern::Tuple(items) => {
            for item in items {
                collect_pattern_bindings(
                    item, scope_id, scopes, decls, decl_types, positions, binding_ty,
                );
            }
        }
        ast::Pattern::Struct { fields, .. } => {
            for (_, binding) in fields {
                if binding == "_" {
                    continue;
                }
                let _ = declare_symbol(
                    decls,
                    decl_types,
                    scopes,
                    positions,
                    scope_id,
                    DeclInfo {
                        name: binding.clone(),
                        kind: "variable".to_string(),
                        detail: format!("match {binding}"),
                        ty: binding_ty.cloned(),
                        signature: None,
                    },
                );
            }
        }
        ast::Pattern::Or(items) => {
            for item in items {
                collect_pattern_bindings(
                    item, scope_id, scopes, decls, decl_types, positions, binding_ty,
                );
            }
        }
        ast::Pattern::Wildcard | ast::Pattern::Int(_) | ast::Pattern::Bool(_) => {}
    }
}

fn collect_expr_semantics(
    expr: &ast::Expr,
    scope_id: usize,
    scopes: &[Scope],
    decls: &[SemanticDecl],
    refs: &mut Vec<SemanticRef>,
    positions: &mut BTreeMap<String, VecDeque<IdentifierToken>>,
) {
    match expr {
        ast::Expr::Ident(name) => resolve_reference(name, scope_id, scopes, decls, refs, positions),
        ast::Expr::Call { callee, args } => {
            if !callee.contains('.') {
                resolve_reference(callee, scope_id, scopes, decls, refs, positions);
            }
            for arg in args {
                collect_expr_semantics(arg, scope_id, scopes, decls, refs, positions);
            }
        }
        ast::Expr::UnsafeBlock { body, meta } => {
            if let Some(meta) = meta {
                resolve_reference(&meta.owner, scope_id, scopes, decls, refs, positions);
            }
            for stmt in body {
                collect_stmt_semantic_refs(stmt, scope_id, scopes, decls, refs, positions);
            }
        }
        ast::Expr::FieldAccess { base, .. } => {
            collect_expr_semantics(base, scope_id, scopes, decls, refs, positions);
        }
        ast::Expr::StructInit { name, fields } => {
            resolve_reference(name, scope_id, scopes, decls, refs, positions);
            for (_, value) in fields {
                collect_expr_semantics(value, scope_id, scopes, decls, refs, positions);
            }
        }
        ast::Expr::EnumInit {
            enum_name, payload, ..
        } => {
            resolve_reference(enum_name, scope_id, scopes, decls, refs, positions);
            for item in payload {
                collect_expr_semantics(item, scope_id, scopes, decls, refs, positions);
            }
        }
        ast::Expr::Closure { body, .. } => {
            collect_expr_semantics(body, scope_id, scopes, decls, refs, positions);
        }
        ast::Expr::Group(inner) | ast::Expr::Await(inner) | ast::Expr::Discard(inner) => {
            collect_expr_semantics(inner, scope_id, scopes, decls, refs, positions)
        }
        ast::Expr::Unary { expr, .. } => {
            collect_expr_semantics(expr, scope_id, scopes, decls, refs, positions)
        }
        ast::Expr::TryCatch {
            try_expr,
            catch_expr,
        } => {
            collect_expr_semantics(try_expr, scope_id, scopes, decls, refs, positions);
            collect_expr_semantics(catch_expr, scope_id, scopes, decls, refs, positions);
        }
        ast::Expr::If {
            condition,
            then_expr,
            else_expr,
        } => {
            collect_expr_semantics(condition, scope_id, scopes, decls, refs, positions);
            collect_expr_semantics(then_expr, scope_id, scopes, decls, refs, positions);
            collect_expr_semantics(else_expr, scope_id, scopes, decls, refs, positions);
        }
        ast::Expr::Binary { left, right, .. } => {
            collect_expr_semantics(left, scope_id, scopes, decls, refs, positions);
            collect_expr_semantics(right, scope_id, scopes, decls, refs, positions);
        }
        ast::Expr::Range { start, end, .. } => {
            collect_expr_semantics(start, scope_id, scopes, decls, refs, positions);
            collect_expr_semantics(end, scope_id, scopes, decls, refs, positions);
        }
        ast::Expr::ArrayLiteral(items) => {
            for item in items {
                collect_expr_semantics(item, scope_id, scopes, decls, refs, positions);
            }
        }
        ast::Expr::Index { base, index } => {
            collect_expr_semantics(base, scope_id, scopes, decls, refs, positions);
            collect_expr_semantics(index, scope_id, scopes, decls, refs, positions);
        }
        ast::Expr::Int(_)
        | ast::Expr::Float { .. }
        | ast::Expr::Char(_)
        | ast::Expr::Bool(_)
        | ast::Expr::Str(_) => {}
        _ => {}
    }
}

fn collect_stmt_semantic_refs(
    stmt: &ast::Stmt,
    scope_id: usize,
    scopes: &[Scope],
    decls: &[SemanticDecl],
    refs: &mut Vec<SemanticRef>,
    positions: &mut BTreeMap<String, VecDeque<IdentifierToken>>,
) {
    match stmt {
        ast::Stmt::Let { value, .. }
        | ast::Stmt::LetPattern { value, .. }
        | ast::Stmt::Assign { value, .. }
        | ast::Stmt::CompoundAssign { value, .. }
        | ast::Stmt::Defer(value)
        | ast::Stmt::Requires(value)
        | ast::Stmt::Ensures(value)
        | ast::Stmt::Expr(value) => {
            collect_expr_semantics(value, scope_id, scopes, decls, refs, positions)
        }
        ast::Stmt::Return(value) => {
            if let Some(value) = value {
                collect_expr_semantics(value, scope_id, scopes, decls, refs, positions);
            }
        }
        ast::Stmt::If {
            condition,
            then_body,
            else_body,
        } => {
            collect_expr_semantics(condition, scope_id, scopes, decls, refs, positions);
            for nested in then_body {
                collect_stmt_semantic_refs(nested, scope_id, scopes, decls, refs, positions);
            }
            for nested in else_body {
                collect_stmt_semantic_refs(nested, scope_id, scopes, decls, refs, positions);
            }
        }
        ast::Stmt::While { condition, body } => {
            collect_expr_semantics(condition, scope_id, scopes, decls, refs, positions);
            for nested in body {
                collect_stmt_semantic_refs(nested, scope_id, scopes, decls, refs, positions);
            }
        }
        ast::Stmt::For {
            init,
            condition,
            step,
            body,
        } => {
            if let Some(init) = init {
                collect_stmt_semantic_refs(init, scope_id, scopes, decls, refs, positions);
            }
            if let Some(condition) = condition {
                collect_expr_semantics(condition, scope_id, scopes, decls, refs, positions);
            }
            if let Some(step) = step {
                collect_stmt_semantic_refs(step, scope_id, scopes, decls, refs, positions);
            }
            for nested in body {
                collect_stmt_semantic_refs(nested, scope_id, scopes, decls, refs, positions);
            }
        }
        ast::Stmt::ForIn { iterable, body, .. } => {
            collect_expr_semantics(iterable, scope_id, scopes, decls, refs, positions);
            for nested in body {
                collect_stmt_semantic_refs(nested, scope_id, scopes, decls, refs, positions);
            }
        }
        ast::Stmt::Loop { body } => {
            for nested in body {
                collect_stmt_semantic_refs(nested, scope_id, scopes, decls, refs, positions);
            }
        }
        ast::Stmt::Match { scrutinee, arms } => {
            collect_expr_semantics(scrutinee, scope_id, scopes, decls, refs, positions);
            for arm in arms {
                if let Some(guard) = &arm.guard {
                    collect_expr_semantics(guard, scope_id, scopes, decls, refs, positions);
                }
                collect_expr_semantics(&arm.value, scope_id, scopes, decls, refs, positions);
            }
        }
        ast::Stmt::Break(_) | ast::Stmt::Continue => {}
    }
}

fn resolve_reference(
    name: &str,
    scope_id: usize,
    scopes: &[Scope],
    decls: &[SemanticDecl],
    refs: &mut Vec<SemanticRef>,
    positions: &mut BTreeMap<String, VecDeque<IdentifierToken>>,
) {
    let Some(decl_id) = resolve_decl_id(name, scope_id, scopes, decls) else {
        let _ = pop_symbol_position(positions, name);
        return;
    };
    if let Some((line, col, len)) = pop_symbol_position(positions, name) {
        refs.push(SemanticRef {
            decl_id,
            line,
            col,
            len,
        });
    }
}

fn resolve_decl_id(
    name: &str,
    scope_id: usize,
    scopes: &[Scope],
    decls: &[SemanticDecl],
) -> Option<usize> {
    let mut scope = Some(scope_id);
    while let Some(id) = scope {
        if let Some(found) = scopes[id]
            .declared
            .iter()
            .rev()
            .find(|decl_id| decls[**decl_id].name == name)
        {
            return Some(*found);
        }
        scope = scopes[id].parent;
    }
    None
}

fn infer_expr_type(
    expr: &ast::Expr,
    scope_id: usize,
    scopes: &[Scope],
    decls: &[SemanticDecl],
    decl_types: &[Option<ast::Type>],
) -> Option<ast::Type> {
    match expr {
        ast::Expr::Int(_) => Some(ast::Type::Int {
            signed: true,
            bits: 32,
        }),
        ast::Expr::Float { bits, .. } => Some(ast::Type::Float {
            bits: bits.unwrap_or(64),
        }),
        ast::Expr::Char(_) => Some(ast::Type::Char),
        ast::Expr::Bool(_) => Some(ast::Type::Bool),
        ast::Expr::Str(_) => Some(ast::Type::Str),
        ast::Expr::Ident(name) => resolve_decl_id(name, scope_id, scopes, decls)
            .and_then(|decl_id| decl_types.get(decl_id).cloned())
            .flatten(),
        ast::Expr::Call { callee, .. } => {
            if callee.contains('.') {
                return None;
            }
            let fn_ty = resolve_decl_id(callee, scope_id, scopes, decls)
                .and_then(|decl_id| decl_types.get(decl_id).cloned())
                .flatten();
            match fn_ty {
                Some(ast::Type::Function { ret, .. }) => Some(*ret),
                _ => None,
            }
        }
        ast::Expr::StructInit { name, .. } => Some(ast::Type::Named {
            name: name.clone(),
            args: Vec::new(),
        }),
        ast::Expr::Tuple(items) => Some(ast::Type::Tuple(
            items
                .iter()
                .filter_map(|item| infer_expr_type(item, scope_id, scopes, decls, decl_types))
                .collect(),
        )),
        ast::Expr::EnumInit { enum_name, .. } => Some(ast::Type::Named {
            name: enum_name.clone(),
            args: Vec::new(),
        }),
        ast::Expr::Closure {
            params,
            return_type,
            ..
        } => {
            let ret = return_type.clone().unwrap_or(ast::Type::Void);
            Some(ast::Type::Function {
                params: params.iter().map(|param| param.ty.clone()).collect(),
                ret: Box::new(ret),
            })
        }
        ast::Expr::Group(inner) | ast::Expr::Discard(inner) => {
            infer_expr_type(inner, scope_id, scopes, decls, decl_types)
        }
        ast::Expr::Await(inner) => {
            match infer_expr_type(inner, scope_id, scopes, decls, decl_types) {
                Some(ast::Type::Future(inner)) => Some(*inner),
                _ => None,
            }
        }
        ast::Expr::Unary { op, expr } => {
            let inner = infer_expr_type(expr, scope_id, scopes, decls, decl_types);
            match op {
                ast::UnaryOp::Not => Some(ast::Type::Bool),
                ast::UnaryOp::Plus | ast::UnaryOp::Neg => inner,
                ast::UnaryOp::BitNot => inner.filter(is_integral_type),
            }
        }
        ast::Expr::Binary { op, left, right } => {
            let left_ty = infer_expr_type(left, scope_id, scopes, decls, decl_types);
            let right_ty = infer_expr_type(right, scope_id, scopes, decls, decl_types);
            match op {
                ast::BinaryOp::And
                | ast::BinaryOp::Or
                | ast::BinaryOp::Eq
                | ast::BinaryOp::Neq
                | ast::BinaryOp::Lt
                | ast::BinaryOp::Lte
                | ast::BinaryOp::Gt
                | ast::BinaryOp::Gte => Some(ast::Type::Bool),
                ast::BinaryOp::Add
                | ast::BinaryOp::Sub
                | ast::BinaryOp::Mul
                | ast::BinaryOp::Div
                | ast::BinaryOp::Mod
                | ast::BinaryOp::BitAnd
                | ast::BinaryOp::BitOr
                | ast::BinaryOp::BitXor
                | ast::BinaryOp::Shl
                | ast::BinaryOp::Shr => left_ty.or(right_ty),
            }
        }
        ast::Expr::If {
            then_expr,
            else_expr,
            ..
        } => {
            let then_ty = infer_expr_type(then_expr, scope_id, scopes, decls, decl_types);
            let else_ty = infer_expr_type(else_expr, scope_id, scopes, decls, decl_types);
            if then_ty == else_ty {
                then_ty
            } else {
                None
            }
        }
        ast::Expr::TryCatch {
            try_expr,
            catch_expr,
        } => {
            let try_ty = infer_expr_type(try_expr, scope_id, scopes, decls, decl_types);
            let catch_ty = infer_expr_type(catch_expr, scope_id, scopes, decls, decl_types);
            if try_ty == catch_ty {
                try_ty
            } else {
                None
            }
        }
        ast::Expr::Range { .. } => Some(ast::Type::Named {
            name: "Range".to_string(),
            args: Vec::new(),
        }),
        ast::Expr::ArrayLiteral(items) => {
            let item_ty = items
                .iter()
                .find_map(|item| infer_expr_type(item, scope_id, scopes, decls, decl_types));
            item_ty.map(|ty| ast::Type::Vec(Box::new(ty)))
        }
        ast::Expr::Index { base, .. } => {
            match infer_expr_type(base, scope_id, scopes, decls, decl_types) {
                Some(ast::Type::Array { elem, .. })
                | Some(ast::Type::Vec(elem))
                | Some(ast::Type::Slice(elem))
                | Some(ast::Type::Deque(elem))
                | Some(ast::Type::Ring(elem))
                | Some(ast::Type::Set(elem)) => Some(*elem),
                Some(ast::Type::Map { value, .. }) => Some(*value),
                Some(ast::Type::Str) => Some(ast::Type::Char),
                Some(ast::Type::Bytes) => Some(ast::Type::Int {
                    signed: false,
                    bits: 8,
                }),
                _ => None,
            }
        }
        ast::Expr::FieldAccess { .. }
        | ast::Expr::UnsafeBlock { .. }
        | ast::Expr::Match { .. }
        | ast::Expr::While { .. }
        | ast::Expr::For { .. }
        | ast::Expr::ForIn { .. }
        | ast::Expr::Loop { .. }
        | ast::Expr::Break(_)
        | ast::Expr::Continue
        | ast::Expr::Return(_)
        | ast::Expr::ObjectLiteral(_) => None,
    }
}

fn is_integral_type(ty: &ast::Type) -> bool {
    matches!(
        ty,
        ast::Type::Int { .. }
            | ast::Type::ISize
            | ast::Type::USize
            | ast::Type::BigInt
            | ast::Type::BigUint
    )
}

fn iterable_item_type(ty: &ast::Type) -> Option<ast::Type> {
    match ty {
        ast::Type::Array { elem, .. }
        | ast::Type::Vec(elem)
        | ast::Type::Slice(elem)
        | ast::Type::Set(elem)
        | ast::Type::Deque(elem)
        | ast::Type::Ring(elem) => Some((**elem).clone()),
        ast::Type::Map { key, value } => {
            Some(ast::Type::Tuple(vec![(**key).clone(), (**value).clone()]))
        }
        ast::Type::Str => Some(ast::Type::Char),
        ast::Type::Bytes => Some(ast::Type::Int {
            signed: false,
            bits: 8,
        }),
        _ => None,
    }
}

pub fn diagnostics_for_path(path: &Path) -> Result<Value> {
    let output = verify_file(path)?;
    let ok = output
        .diagnostic_details
        .iter()
        .all(|diag| !matches!(diag.severity, diagnostics::Severity::Error));
    Ok(json!({
        "schemaVersion": diagnostics::DIAGNOSTICS_SCHEMA_VERSION,
        "ok": ok,
        "module": output.module,
        "diagnostics": output.diagnostic_details,
    }))
}

pub fn definition_for_symbol(path: &Path, symbol: &str) -> Result<LspSymbol> {
    let resolved = resolve_source(path)?;
    let parsed = parse_program(&resolved.source_path)?;
    let symbols = index_semantic_symbols_from_paths(&parsed.module_paths)?;
    if let Some(found) = symbols.into_iter().find(|entry| entry.symbol == symbol) {
        return Ok(found);
    }
    core_surface::definition(symbol)?.ok_or_else(|| anyhow!("symbol `{symbol}` not found"))
}

pub fn hover_for_symbol(path: &Path, symbol: &str) -> Result<Value> {
    let resolved = resolve_source(path)?;
    let parsed = parse_program(&resolved.source_path)?;
    let info = parsed.module.items.iter().find_map(|item| match item {
        ast::Item::Function(function) if function.name == symbol => Some(json!({
            "symbol": symbol,
            "kind": "function",
            "signature": function_detail(function),
        })),
        ast::Item::Struct(s) if s.name == symbol => Some(json!({
            "symbol": symbol,
            "kind": "struct",
            "signature": format!("struct {}", s.name),
        })),
        ast::Item::Enum(e) if e.name == symbol => Some(json!({
            "symbol": symbol,
            "kind": "enum",
            "signature": format!("enum {}", e.name),
        })),
        ast::Item::Trait(t) if t.name == symbol => Some(json!({
            "symbol": symbol,
            "kind": "trait",
            "signature": format!("trait {}", t.name),
        })),
        ast::Item::Test(test) if test.name == symbol => Some(json!({
            "symbol": symbol,
            "kind": "test",
            "signature": format!("test \"{}\" {}", test.name, if test.deterministic { "{}" } else { "nondet {}" }),
        })),
        _ => None,
    });

    if let Some(info) = info {
        return Ok(info);
    }
    if let Some(found) = index_semantic_symbols_from_paths(&parsed.module_paths)?
        .into_iter()
        .find(|entry| entry.symbol == symbol)
    {
        return Ok(json!({"symbol": symbol, "kind": found.kind, "signature": found.detail}));
    }
    core_surface::hover(symbol)?.ok_or_else(|| anyhow!("symbol `{symbol}` not found"))
}

pub fn rename_on_disk(path: &Path, from: &str, to: &str) -> Result<RenameSummary> {
    if from.trim().is_empty() || to.trim().is_empty() {
        bail!("rename requires non-empty symbols");
    }
    let resolved = resolve_source(path)?;
    let parsed = parse_program(&resolved.source_path)?;
    let symbols = index_semantic_symbols_from_paths(&parsed.module_paths)?;
    let is_declared = symbols.iter().any(|entry| entry.symbol == from);
    if !is_declared {
        bail!("rename target `{from}` is not a declared semantic symbol");
    }
    if from.contains('.') {
        return trait_surface::rename_on_disk(&parsed.module_paths, from, to);
    }
    let mut changed_files = Vec::new();
    let mut replacements = 0usize;

    for module_path in &parsed.module_paths {
        let original = std::fs::read_to_string(module_path).with_context(|| {
            format!(
                "failed reading module for rename: {}",
                module_path.display()
            )
        })?;
        let (updated, count) = replace_symbol_identifier_tokens(&original, from, to);
        if count > 0 {
            std::fs::write(module_path, updated.as_bytes()).with_context(|| {
                format!("failed writing renamed module: {}", module_path.display())
            })?;
            replacements += count;
            changed_files.push(module_path.display().to_string());
        }
    }

    Ok(RenameSummary {
        from: from.to_string(),
        to: to.to_string(),
        replacements,
        files: changed_files,
    })
}

pub fn smoke(path: &Path) -> Result<Value> {
    let diagnostics = diagnostics_for_path(path)?;
    let resolved = resolve_source(path)?;
    let parsed = parse_program(&resolved.source_path)?;
    let symbols = index_symbols_from_paths(&parsed.module_paths)?;
    let has_main = symbols.iter().any(|entry| entry.symbol == "main");
    if !has_main {
        bail!("lsp smoke failed: no `main` definition found");
    }
    Ok(json!({
        "ok": true,
        "symbols": symbols.len(),
        "diagnostics": diagnostics
            .get("diagnostics")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        "features": [
            "diagnostics",
            "definition",
            "hover",
            "completion",
            "references",
            "rename",
            "signatureHelp",
            "documentSymbol",
            "workspaceSymbol",
            "codeAction",
            "inlayHint",
            "semanticTokens"
        ]
    }))
}

pub fn serve_stdio(root_hint: Option<&Path>) -> Result<()> {
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let stdout = std::io::stdout();
    let mut writer = stdout.lock();

    let mut ws = WorkspaceState {
        root: root_hint.map(Path::to_path_buf),
        ..WorkspaceState::default()
    };

    while let Some(msg) = read_lsp_message(&mut reader)? {
        handle_lsp_message(&mut ws, &msg, &mut writer)?;
        if msg.get("method").and_then(Value::as_str) == Some("exit") {
            break;
        }
    }

    Ok(())
}

fn handle_lsp_message(ws: &mut WorkspaceState, msg: &Value, writer: &mut dyn Write) -> Result<()> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Value::as_str);
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

    let Some(method) = method else {
        return Ok(());
    };

    if ws.shutting_down && method != "exit" {
        if let Some(id) = id {
            write_lsp_message(
                writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32600,
                        "message": "server is shutting down"
                    }
                }),
            )?;
        }
        return Ok(());
    }

    match method {
        "initialize" => {
            if let Some(root_uri) = params.get("rootUri").and_then(Value::as_str) {
                ws.root = uri_to_path(root_uri);
            }
            if let Some(id) = id {
                write_lsp_message(
                    writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "capabilities": {
                                "textDocumentSync": {
                                    "openClose": true,
                                    "change": 2,
                                    "save": true
                                },
                                "hoverProvider": true,
                                "definitionProvider": true,
                                "referencesProvider": true,
                                "renameProvider": true,
                                "completionProvider": {
                                    "triggerCharacters": ["."]
                                },
                                "signatureHelpProvider": {
                                    "triggerCharacters": ["(", ","]
                                },
                                "documentSymbolProvider": true,
                                "workspaceSymbolProvider": true,
                                "codeActionProvider": true,
                                "inlayHintProvider": true,
                                "semanticTokensProvider": {
                                    "legend": {
                                        "tokenTypes": ["keyword", "function", "struct", "enum", "type", "variable", "string", "number", "comment", "operator"],
                                        "tokenModifiers": []
                                    },
                                    "full": true
                                }
                            },
                            "serverInfo": {
                                "name": "fozzy-lsp",
                                "version": "1.0.0"
                            }
                        }
                    }),
                )?;
            }
        }
        "initialized" => {}
        "shutdown" => {
            ws.shutting_down = true;
            if let Some(id) = id {
                write_lsp_message(writer, &json!({"jsonrpc": "2.0", "id": id, "result": null}))?;
            }
        }
        "exit" => {}
        "textDocument/didOpen" => {
            let text_doc = params
                .get("textDocument")
                .ok_or_else(|| anyhow!("didOpen missing textDocument"))?;
            let uri = text_doc
                .get("uri")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("didOpen missing uri"))?;
            let text = text_doc
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let version = text_doc.get("version").and_then(Value::as_i64).unwrap_or(0);
            if let Some(path) = uri_to_path(uri) {
                if !is_supported_lsp_path(&path) {
                    ws.docs.remove(uri);
                    publish_empty_diagnostics(uri, writer)?;
                    return Ok(());
                }
                ws.docs.insert(
                    uri.to_string(),
                    Document {
                        path,
                        version,
                        text: text.to_string(),
                    },
                );
                *ws.semantics_cache.borrow_mut() = None;
                publish_diagnostics(ws, uri, writer)?;
            }
        }
        "textDocument/didChange" => {
            let text_doc = params
                .get("textDocument")
                .ok_or_else(|| anyhow!("didChange missing textDocument"))?;
            let uri = text_doc
                .get("uri")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("didChange missing uri"))?;
            if let Some(path) = uri_to_path(uri) {
                if !is_supported_lsp_path(&path) {
                    ws.docs.remove(uri);
                    publish_empty_diagnostics(uri, writer)?;
                    return Ok(());
                }
            }
            let version = text_doc.get("version").and_then(Value::as_i64).unwrap_or(0);
            let Some(doc) = ws.docs.get_mut(uri) else {
                return Ok(());
            };
            let changes = params
                .get("contentChanges")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            apply_incremental_changes(&mut doc.text, &changes)?;
            doc.version = version;
            *ws.semantics_cache.borrow_mut() = None;
            publish_diagnostics(ws, uri, writer)?;
        }
        "textDocument/didClose" => {
            if let Some(uri) = params
                .get("textDocument")
                .and_then(|td| td.get("uri"))
                .and_then(Value::as_str)
            {
                ws.docs.remove(uri);
                *ws.semantics_cache.borrow_mut() = None;
                publish_empty_diagnostics(uri, writer)?;
            }
        }
        "textDocument/hover" => {
            if let Some(id) = id {
                let result = lsp_hover_at_position(ws, &params)?;
                write_lsp_message(
                    writer,
                    &json!({"jsonrpc": "2.0", "id": id, "result": result}),
                )?;
            }
        }
        "textDocument/definition" => {
            if let Some(id) = id {
                let result = lsp_definition_at_position(ws, &params)?;
                write_lsp_message(
                    writer,
                    &json!({"jsonrpc": "2.0", "id": id, "result": result}),
                )?;
            }
        }
        "textDocument/completion" => {
            if let Some(id) = id {
                let result = lsp_completion(ws, &params)?;
                write_lsp_message(
                    writer,
                    &json!({"jsonrpc": "2.0", "id": id, "result": result}),
                )?;
            }
        }
        "textDocument/signatureHelp" => {
            if let Some(id) = id {
                let result = lsp_signature_help(ws, &params)?;
                write_lsp_message(
                    writer,
                    &json!({"jsonrpc": "2.0", "id": id, "result": result}),
                )?;
            }
        }
        "textDocument/documentSymbol" => {
            if let Some(id) = id {
                let result = lsp_document_symbol(ws, &params)?;
                write_lsp_message(
                    writer,
                    &json!({"jsonrpc": "2.0", "id": id, "result": result}),
                )?;
            }
        }
        "workspace/symbol" => {
            if let Some(id) = id {
                let result = lsp_workspace_symbol(ws, &params)?;
                write_lsp_message(
                    writer,
                    &json!({"jsonrpc": "2.0", "id": id, "result": result}),
                )?;
            }
        }
        "textDocument/codeAction" => {
            if let Some(id) = id {
                let result = lsp_code_action(ws, &params)?;
                write_lsp_message(
                    writer,
                    &json!({"jsonrpc": "2.0", "id": id, "result": result}),
                )?;
            }
        }
        "textDocument/inlayHint" => {
            if let Some(id) = id {
                let result = lsp_inlay_hints(ws, &params)?;
                write_lsp_message(
                    writer,
                    &json!({"jsonrpc": "2.0", "id": id, "result": result}),
                )?;
            }
        }
        "textDocument/references" => {
            if let Some(id) = id {
                let result = lsp_references(ws, &params)?;
                write_lsp_message(
                    writer,
                    &json!({"jsonrpc": "2.0", "id": id, "result": result}),
                )?;
            }
        }
        "textDocument/rename" => {
            if let Some(id) = id {
                let result = lsp_rename(ws, &params)?;
                write_lsp_message(
                    writer,
                    &json!({"jsonrpc": "2.0", "id": id, "result": result}),
                )?;
            }
        }
        "textDocument/semanticTokens/full" => {
            if let Some(id) = id {
                let result = lsp_semantic_tokens(ws, &params)?;
                write_lsp_message(
                    writer,
                    &json!({"jsonrpc": "2.0", "id": id, "result": result}),
                )?;
            }
        }
        _ => {
            if let Some(id) = id {
                write_lsp_message(
                    writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32601,
                            "message": format!("unsupported method: {method}")
                        }
                    }),
                )?;
            }
        }
    }

    Ok(())
}

fn lsp_hover_at_position(ws: &WorkspaceState, params: &Value) -> Result<Value> {
    let (uri, line, character) = request_position(params)?;
    let semantics = workspace_semantics(ws, Some(&uri))?;
    let Some((id, range)) = symbol_target_at_position(&semantics, &uri, line, character) else {
        return Ok(Value::Null);
    };
    let decl = &semantics.files[id.file_idx].decls[id.decl_idx];
    let detail = if let Some(ty) = &decl.ty {
        if decl.detail.contains(':') || decl.detail.starts_with("fn ") {
            decl.detail.clone()
        } else {
            format!("{}: {ty}", decl.detail)
        }
    } else {
        decl.detail.clone()
    };
    Ok(json!({
        "contents": {
            "kind": "markdown",
            "value": format!("```fzy\n{}\n```", detail)
        },
        "range": symbol_range(range.0, range.1, range.2)
    }))
}

fn lsp_definition_at_position(ws: &WorkspaceState, params: &Value) -> Result<Value> {
    let (uri, line, character) = request_position(params)?;
    let semantics = workspace_semantics(ws, Some(&uri))?;
    let Some((id, _)) = symbol_target_at_position(&semantics, &uri, line, character) else {
        return Ok(json!([]));
    };
    let file = &semantics.files[id.file_idx];
    let decl = &file.decls[id.decl_idx];
    Ok(json!([{
        "uri": path_to_uri(&file.path),
        "range": symbol_range(decl.line, decl.col, decl.len),
    }]))
}

fn lsp_completion(ws: &WorkspaceState, params: &Value) -> Result<Value> {
    let uri = params
        .get("textDocument")
        .and_then(|td| td.get("uri"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("completion missing uri"))?;
    let line = params
        .get("position")
        .and_then(|p| p.get("line"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let semantics = workspace_semantics(ws, Some(uri))?;
    let Some(file_idx) = file_index_for_uri(&semantics, uri) else {
        return Ok(json!({"isIncomplete": false, "items": []}));
    };
    let file = &semantics.files[file_idx];
    let character = params
        .get("position")
        .and_then(|p| p.get("character"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let doc = workspace_doc(ws, uri)?;
    let row = doc.text.lines().nth(line).unwrap_or("");
    let member = file
        .source_names
        .iter()
        .filter(|name| {
            name.line == line && character >= name.col && character <= name.col + name.len + 1
        })
        .find_map(|name| {
            row.get(name.col..character)
                .and_then(|prefix| prefix.rsplit_once('.'))
                .map(|(namespace, _)| (namespace.to_string(), name.col))
        })
        .filter(|(namespace, _)| {
            semantics.files.iter().any(|file| {
                file.decls
                    .iter()
                    .any(|decl| decl.name.starts_with(&format!("{namespace}.")))
            })
        });
    let mut ranked = Vec::<(usize, usize, String, usize, String)>::new();
    let mut seen = BTreeSet::<String>::new();
    for decl in &file.decls {
        if member.is_some() || decl.line > line {
            continue;
        }
        if !seen.insert(decl.name.clone()) {
            continue;
        }
        let kind_rank = match decl.kind.as_str() {
            "parameter" => 0,
            "variable" => 1,
            "function" => 2,
            "struct" | "enum" | "trait" => 3,
            _ => 4,
        };
        ranked.push((
            kind_rank,
            line.saturating_sub(decl.line),
            decl.name.clone(),
            completion_kind(&decl.kind),
            decl.detail.clone(),
        ));
    }
    ranked.sort();
    let mut items = ranked
        .into_iter()
        .map(|(_, _, label, kind, detail)| {
            json!({
                "label": label,
                "kind": kind,
                "detail": detail,
            })
        })
        .collect::<Vec<_>>();

    for api_file in semantics
        .files
        .iter()
        .filter(|file| file.read_only || member.is_some())
    {
        for decl in api_file.decls.iter().filter(|decl| decl.scope_id == 0) {
            if let Some((namespace, _)) = &member {
                if !decl.name.starts_with(&format!("{namespace}.")) {
                    continue;
                }
            }
            if seen.insert(decl.name.clone()) {
                let mut item = json!({"label": decl.name, "kind": completion_kind(&decl.kind), "detail": decl.detail});
                if let Some((namespace, start)) = &member {
                    item["label"] = json!(decl
                        .name
                        .strip_prefix(&format!("{namespace}."))
                        .unwrap_or(&decl.name));
                    item["textEdit"] = json!({"range": symbol_range(line, *start, character - start), "newText": decl.name});
                }
                items.push(item);
            }
        }
    }

    let keywords = [
        "fn", "host", "pure", "device", "kernel", "struct", "enum", "trait", "impl", "test",
        "async", "unsafe", "return", "if", "else", "while", "match", "let", "requires", "ensures",
        "defer", "mod", "use", "rpc",
    ];
    for kw in keywords.into_iter().filter(|_| member.is_none()) {
        if seen.insert(kw.to_string()) {
            items.push(json!({"label": kw, "kind": 14}));
        }
    }
    Ok(json!({"isIncomplete": false, "items": items}))
}

fn lsp_signature_help(ws: &WorkspaceState, params: &Value) -> Result<Value> {
    let (uri, line, character) = request_position(params)?;
    let doc = workspace_doc(ws, &uri)?;
    let Some((callee, arg_index)) = call_context_at_position(&doc.text, line, character) else {
        return Ok(Value::Null);
    };
    let semantics = workspace_semantics(ws, Some(&uri))?;
    for file in &semantics.files {
        for decl in &file.decls {
            if decl.name != callee || decl.kind != "function" {
                continue;
            }
            let Some(signature) = &decl.signature else {
                continue;
            };
            let label = signature_label_for_decl(decl);
            return Ok(json!({
                "activeSignature": 0,
                "activeParameter": arg_index,
                "signatures": [{
                    "label": label,
                    "parameters": signature
                        .params
                        .iter()
                        .map(|param| json!({
                            "label": match &param.ty {
                                Some(ty) => format!("{}: {}", param.name, ty),
                                None => param.name.clone(),
                            }
                        }))
                        .collect::<Vec<_>>()
                }]
            }));
        }
    }
    Ok(Value::Null)
}

fn lsp_document_symbol(ws: &WorkspaceState, params: &Value) -> Result<Value> {
    let uri = params
        .get("textDocument")
        .and_then(|td| td.get("uri"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("documentSymbol missing uri"))?;
    let semantics = workspace_semantics(ws, Some(uri))?;
    let Some(file_idx) = file_index_for_uri(&semantics, uri) else {
        return Ok(json!([]));
    };
    let file = &semantics.files[file_idx];
    let symbols = file
        .decls
        .iter()
        .filter(|decl| decl.scope_id == 0)
        .map(|decl| {
            json!({
                "name": decl.name,
                "kind": document_symbol_kind(&decl.kind),
                "detail": decl.detail,
                "range": symbol_range(decl.line, decl.col, decl.len.max(1)),
                "selectionRange": symbol_range(decl.line, decl.col, decl.len.max(1)),
            })
        })
        .collect::<Vec<_>>();
    Ok(json!(symbols))
}

fn lsp_workspace_symbol(ws: &WorkspaceState, params: &Value) -> Result<Value> {
    let query = params
        .get("query")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let semantics = workspace_semantics(ws, ws.docs.keys().next().map(String::as_str))?;
    let mut out = Vec::new();
    for file in &semantics.files {
        for decl in &file.decls {
            if decl.scope_id != 0 {
                continue;
            }
            if !query.is_empty() && !decl.name.to_ascii_lowercase().contains(&query) {
                continue;
            }
            out.push(json!({
                "name": decl.name,
                "kind": document_symbol_kind(&decl.kind),
                "location": {
                    "uri": path_to_uri(&file.path),
                    "range": symbol_range(decl.line, decl.col, decl.len.max(1)),
                },
                "containerName": file
                    .path
                    .file_name()
                    .and_then(|value| value.to_str())
                    .unwrap_or("module")
            }));
        }
    }
    out.sort_by_key(|a| a.to_string());
    Ok(json!(out))
}

fn lsp_code_action(ws: &WorkspaceState, params: &Value) -> Result<Value> {
    let uri = params
        .get("textDocument")
        .and_then(|td| td.get("uri"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("codeAction missing uri"))?;
    let diagnostics = params
        .get("context")
        .and_then(|ctx| ctx.get("diagnostics"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut actions = Vec::new();
    for diag in diagnostics {
        let Some(message) = diag.get("message").and_then(Value::as_str) else {
            continue;
        };
        if !message.contains("expected `;`") {
            continue;
        }
        let line = diag
            .get("range")
            .and_then(|v| v.get("end"))
            .and_then(|v| v.get("line"))
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let col = diag
            .get("range")
            .and_then(|v| v.get("end"))
            .and_then(|v| v.get("character"))
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        actions.push(json!({
            "title": "Insert missing semicolon",
            "kind": "quickfix",
            "edit": {
                "changes": {
                    uri: [{
                        "range": symbol_range(line, col, 0),
                        "newText": ";"
                    }]
                }
            }
        }));
    }
    let _ = ws;
    Ok(json!(actions))
}

fn lsp_inlay_hints(ws: &WorkspaceState, params: &Value) -> Result<Value> {
    let uri = params
        .get("textDocument")
        .and_then(|td| td.get("uri"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("inlayHint missing uri"))?;
    let doc_text = workspace_doc(ws, uri)?.text.clone();
    let semantics = workspace_semantics(ws, Some(uri))?;
    let file_idx = file_index_for_uri(&semantics, uri);
    let mut function_params = BTreeMap::<String, Vec<String>>::new();
    for file in &semantics.files {
        for decl in &file.decls {
            if decl.kind != "function" {
                continue;
            }
            if let Some(signature) = &decl.signature {
                function_params.insert(
                    decl.name.clone(),
                    signature
                        .params
                        .iter()
                        .map(|param| param.name.clone())
                        .collect(),
                );
            }
        }
    }
    let mut hints = Vec::new();
    for (callee, arg_index, line, col) in call_arg_positions(&doc_text) {
        let Some(params) = function_params.get(&callee) else {
            continue;
        };
        let Some(name) = params.get(arg_index) else {
            continue;
        };
        hints.push(json!({
            "position": {"line": line, "character": col},
            "label": format!("{name}:"),
            "kind": 2
        }));
    }
    if let Some(file_idx) = file_idx {
        for decl in &semantics.files[file_idx].decls {
            if decl.kind != "variable" {
                continue;
            }
            if !decl.detail.starts_with("let ") {
                continue;
            }
            let Some(ty) = &decl.ty else {
                continue;
            };
            hints.push(json!({
                "position": {"line": decl.line, "character": decl.col + decl.len},
                "label": format!(": {ty}"),
                "kind": 1
            }));
        }
    }
    Ok(json!(hints))
}

fn lsp_references(ws: &WorkspaceState, params: &Value) -> Result<Value> {
    let (uri, line, character) = request_position(params)?;
    let semantics = workspace_semantics(ws, Some(&uri))?;
    let Some((id, _)) = symbol_target_at_position(&semantics, &uri, line, character) else {
        return Ok(json!([]));
    };
    Ok(json!(locations_for_decl(&semantics, id)))
}

fn lsp_rename(ws: &WorkspaceState, params: &Value) -> Result<Value> {
    let (uri, line, character) = request_position(params)?;
    let new_name = params
        .get("newName")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("rename missing newName"))?;
    let valid_name = parser::parse(&format!("fn {new_name}() {{}}"), "rename").ok().is_some_and(|module| module.items.len() == 1 && matches!(&module.items[0], ast::Item::Function(function) if function.name == new_name));
    if !valid_name {
        bail!("rename newName must be a valid language identifier");
    }
    let semantics = workspace_semantics(ws, Some(&uri))?;
    let Some((id, _)) = symbol_target_at_position(&semantics, &uri, line, character) else {
        return Ok(Value::Null);
    };
    if semantics.files[id.file_idx].read_only {
        bail!("core language symbols cannot be renamed");
    }
    let target = &semantics.files[id.file_idx].decls[id.decl_idx];
    if target.method_receiver.is_some() || target.rename_family.is_some() {
        for (file_idx, file) in semantics
            .files
            .iter()
            .enumerate()
            .filter(|(_, file)| !file.read_only)
        {
            for (decl_idx, decl) in file.decls.iter().enumerate() {
                if (file_idx == id.file_idx && decl_idx == id.decl_idx)
                    || (target.rename_family.is_some()
                        && target.rename_family == decl.rename_family)
                {
                    if let Some((receiver, _)) = decl.name.rsplit_once('.') {
                        let renamed = format!("{receiver}.{new_name}");
                        if file
                            .decls
                            .iter()
                            .any(|other| other.name == renamed && other.name != decl.name)
                        {
                            bail!("rename would conflict with method `{renamed}`");
                        }
                    }
                }
            }
        }
    }
    let mut locations = Vec::new();
    for (file_idx, file) in semantics
        .files
        .iter()
        .enumerate()
        .filter(|(_, file)| !file.read_only)
    {
        for (decl_idx, decl) in file.decls.iter().enumerate() {
            if (file_idx == id.file_idx && decl_idx == id.decl_idx)
                || (target.rename_family.is_some() && target.rename_family == decl.rename_family)
            {
                locations.extend(locations_for_decl(
                    &semantics,
                    GlobalDeclId { file_idx, decl_idx },
                ));
            }
        }
    }
    let mut changes = BTreeMap::<String, Vec<Value>>::new();
    let member_name = target.name.rsplit('.').next().unwrap_or(&target.name);
    for location in locations {
        let Some(uri) = location.get("uri").and_then(Value::as_str) else {
            continue;
        };
        let Some(mut range) = location.get("range").cloned() else {
            continue;
        };
        if target.method_receiver.is_some() || target.rename_family.is_some() {
            if let Some(end) = range["end"]["character"].as_u64() {
                range["start"]["character"] = json!(end.saturating_sub(member_name.len() as u64));
            }
        }
        let edit = json!({"range": range, "newText": new_name});
        let edits = changes.entry(uri.to_string()).or_default();
        if !edits.contains(&edit) {
            edits.push(edit);
        }
    }
    Ok(json!({"changes": changes}))
}

fn file_index_for_uri(semantics: &WorkspaceSemantics, uri: &str) -> Option<usize> {
    let path = uri_to_path(uri)?;
    semantics.files.iter().position(|file| file.path == path)
}

fn symbol_target_at_position(
    semantics: &WorkspaceSemantics,
    uri: &str,
    line: usize,
    character: usize,
) -> Option<(GlobalDeclId, (usize, usize, usize))> {
    let file_idx = file_index_for_uri(semantics, uri)?;
    let file = &semantics.files[file_idx];
    for reference in &file.refs {
        if reference.line == line
            && character >= reference.col
            && character <= reference.col + reference.len
        {
            return Some((
                GlobalDeclId {
                    file_idx,
                    decl_idx: reference.decl_id,
                },
                (reference.line, reference.col, reference.len),
            ));
        }
    }
    for reference in &file.source_names {
        if reference.line == line
            && character >= reference.col
            && character < reference.col + reference.len
        {
            for (target_file, candidate) in semantics.files.iter().enumerate() {
                if let Some((decl_idx, _)) = candidate.decls.iter().enumerate().find(|(_, decl)| {
                    decl.scope_id == 0
                        && decl.name == trait_surface::reference_name(file, reference)
                }) {
                    return Some((
                        GlobalDeclId {
                            file_idx: target_file,
                            decl_idx,
                        },
                        (reference.line, reference.col, reference.len),
                    ));
                }
            }
        }
    }
    for (decl_idx, decl) in file.decls.iter().enumerate() {
        if decl.line == line && character >= decl.col && character <= decl.col + decl.len {
            return Some((
                GlobalDeclId { file_idx, decl_idx },
                (decl.line, decl.col, decl.len),
            ));
        }
    }
    None
}

fn locations_for_decl(semantics: &WorkspaceSemantics, id: GlobalDeclId) -> Vec<Value> {
    let mut out = Vec::new();
    let decl_file = &semantics.files[id.file_idx];
    let decl = &decl_file.decls[id.decl_idx];
    out.push(json!({
        "uri": path_to_uri(&decl_file.path),
        "range": symbol_range(decl.line, decl.col, decl.len),
    }));

    for (file_idx, file) in semantics.files.iter().enumerate() {
        for reference in &file.refs {
            if reference.decl_id != id.decl_idx || file_idx != id.file_idx {
                continue;
            }
            out.push(json!({
                "uri": path_to_uri(&file.path),
                "range": symbol_range(reference.line, reference.col, reference.len),
            }));
        }
    }
    for file in semantics.files.iter().filter(|file| !file.read_only) {
        let uri = path_to_uri(&file.path);
        for reference in file
            .source_names
            .iter()
            .filter(|reference| trait_surface::reference_name(file, reference) == decl.name)
        {
            if symbol_target_at_position(semantics, &uri, reference.line, reference.col)
                .is_some_and(|(target, _)| target == id)
            {
                out.push(json!({"uri": uri, "range": symbol_range(reference.line, reference.col, reference.len)}));
            }
        }
    }
    out.sort_by_key(Value::to_string);
    out.dedup();
    out
}

fn document_symbol_kind(kind: &str) -> usize {
    match kind {
        "function" => 12,
        "struct" => 23,
        "enum" => 10,
        "trait" => 11,
        "test" => 6,
        "variable" | "parameter" => 13,
        _ => 13,
    }
}

fn call_context_at_position(
    source: &str,
    line: usize,
    character: usize,
) -> Option<(String, usize)> {
    let mut stack = Vec::<(String, usize, bool)>::new();
    let mut last_ident = None::<String>;
    for (line_idx, row) in source.lines().enumerate() {
        if line_idx > line {
            break;
        }
        let limit = if line_idx == line {
            character.min(row.len())
        } else {
            row.len()
        };
        let segment = &row[..limit];
        let mut i = 0usize;
        let bytes = segment.as_bytes();
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                break;
            }
            if is_ident_byte(b) && b != b'.' {
                let start = i;
                let mut end = i + 1;
                while end < bytes.len() && is_ident_byte(bytes[end]) {
                    end += 1;
                }
                last_ident = Some(segment[start..end].to_string());
                i = end;
                continue;
            }
            if b == b'<' && last_ident.is_some() {
                if let Some(end) = trait_surface::type_args_end(bytes, i) {
                    i = end;
                    continue;
                }
            }
            match b {
                b'(' => {
                    if let Some(name) = last_ident.take() {
                        stack.push((name, 0, true));
                    } else {
                        stack.push((String::new(), 0, false));
                    }
                }
                b',' => {
                    if let Some((_, idx, is_call)) = stack.last_mut() {
                        if *is_call {
                            *idx += 1;
                        }
                    }
                }
                b')' => {
                    let _ = stack.pop();
                }
                _ => {}
            }
            i += 1;
        }
    }
    while let Some((name, idx, is_call)) = stack.pop() {
        if is_call && !name.is_empty() {
            return Some((name, idx));
        }
    }
    None
}

fn call_arg_positions(source: &str) -> Vec<(String, usize, usize, usize)> {
    let mut out = Vec::new();
    for (line_idx, line) in source.lines().enumerate() {
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if !is_ident_byte(bytes[i]) || bytes[i] == b'.' {
                i += 1;
                continue;
            }
            let start = i;
            let mut end = i + 1;
            while end < bytes.len() && is_ident_byte(bytes[end]) {
                end += 1;
            }
            let callee = line[start..end].to_string();
            let mut cursor = end;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor < bytes.len() && bytes[cursor] == b'<' {
                if let Some(end) = trait_surface::type_args_end(bytes, cursor) {
                    cursor = end;
                }
            }
            if cursor >= bytes.len() || bytes[cursor] != b'(' {
                i = end;
                continue;
            }
            cursor += 1;
            let mut arg_index = 0usize;
            let mut at_arg_start = true;
            while cursor < bytes.len() {
                let ch = bytes[cursor];
                if ch == b')' {
                    break;
                }
                if ch == b',' {
                    arg_index += 1;
                    at_arg_start = true;
                    cursor += 1;
                    continue;
                }
                if at_arg_start && !ch.is_ascii_whitespace() {
                    out.push((callee.clone(), arg_index, line_idx, cursor));
                    at_arg_start = false;
                }
                cursor += 1;
            }
            i = end;
        }
    }
    out
}

fn lsp_semantic_tokens(ws: &WorkspaceState, params: &Value) -> Result<Value> {
    let uri = params
        .get("textDocument")
        .and_then(|td| td.get("uri"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("semanticTokens missing uri"))?;
    let doc = workspace_doc(ws, uri)?;
    let mut tokens = collect_semantic_tokens(&doc.text);
    tokens.sort_by_key(|token| (token.0, token.1));

    let mut data = Vec::<u32>::new();
    let mut prev_line = 0usize;
    let mut prev_col = 0usize;

    for (line, col, len, token_type) in tokens {
        let delta_line = line.saturating_sub(prev_line);
        let delta_start = if delta_line == 0 {
            col.saturating_sub(prev_col)
        } else {
            col
        };
        data.push(delta_line as u32);
        data.push(delta_start as u32);
        data.push(len as u32);
        data.push(token_type as u32);
        data.push(0);
        prev_line = line;
        prev_col = col;
    }

    Ok(json!({"data": data}))
}

fn publish_diagnostics(ws: &WorkspaceState, uri: &str, writer: &mut dyn Write) -> Result<()> {
    let doc = workspace_doc(ws, uri)?;
    let output = verify_file_with_root_source(&doc.path, Some(&doc.text))?;

    let payload = output
        .diagnostic_details
        .iter()
        .map(to_lsp_diagnostic)
        .collect::<Vec<_>>();
    write_lsp_message(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": uri,
                "diagnostics": payload,
            }
        }),
    )
}

fn publish_empty_diagnostics(uri: &str, writer: &mut dyn Write) -> Result<()> {
    write_lsp_message(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": uri,
                "diagnostics": [],
            }
        }),
    )
}

fn index_semantic_symbols_from_paths(paths: &[PathBuf]) -> Result<Vec<LspSymbol>> {
    let mut symbols = Vec::new();
    for module_path in paths {
        let source = std::fs::read_to_string(module_path).with_context(|| {
            format!(
                "failed reading module for semantic lsp index: {}",
                module_path.display()
            )
        })?;
        let file = build_semantic_file(module_path, &source);
        for decl in file.decls.into_iter().filter(|decl| decl.scope_id == 0) {
            symbols.push(LspSymbol {
                symbol: decl.name,
                kind: decl.kind,
                file: module_path.display().to_string(),
                line: decl.line + 1,
                col: decl.col + 1,
                detail: decl.detail,
            });
        }
    }
    Ok(symbols)
}

fn index_symbols_from_paths(paths: &[PathBuf]) -> Result<Vec<LspSymbol>> {
    let mut symbols = Vec::new();
    for module_path in paths {
        let source = std::fs::read_to_string(module_path).with_context(|| {
            format!(
                "failed reading module for lsp index: {}",
                module_path.display()
            )
        })?;
        for occ in collect_symbol_occurrences(&source, module_path) {
            if matches!(
                occ.kind.as_str(),
                "function" | "const" | "static" | "struct" | "enum" | "trait" | "test" | "rpc"
            ) {
                symbols.push(LspSymbol {
                    symbol: occ.name,
                    kind: occ.kind,
                    file: module_path.display().to_string(),
                    line: occ.line + 1,
                    col: occ.col + 1,
                    detail: occ.detail,
                });
            }
        }
    }
    Ok(symbols)
}

fn collect_symbol_occurrences(source: &str, path: &Path) -> Vec<SymbolOccurrence> {
    let mut out = Vec::new();
    for (line_number, raw_line) in source.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }

        if let Some((kind, name, col)) = parse_decl_symbol(raw_line) {
            out.push(SymbolOccurrence {
                name,
                kind,
                line: line_number,
                col,
                detail: line.to_string(),
            });
        }

        if line.starts_with("let ") {
            if let Some((name, col)) = parse_let_symbol(raw_line) {
                out.push(SymbolOccurrence {
                    name,
                    kind: "variable".to_string(),
                    line: line_number,
                    col,
                    detail: line.to_string(),
                });
            }
        }
    }

    if out.is_empty() {
        let stem = path
            .file_stem()
            .and_then(|value| value.to_str())
            .unwrap_or("module")
            .to_string();
        out.push(SymbolOccurrence {
            name: stem,
            kind: "module".to_string(),
            line: 0,
            col: 0,
            detail: "module".to_string(),
        });
    }

    out
}

fn parse_decl_symbol(raw_line: &str) -> Option<(String, String, usize)> {
    if let Some((kind, col, len)) = first_decl_keyword(raw_line) {
        let suffix = &raw_line[(col + len)..];
        let name_offset = suffix.find(|ch: char| !ch.is_whitespace())?;
        let name_start = col + len + name_offset;
        let name = raw_line[name_start..]
            .split(|ch: char| ch == '(' || ch == '{' || ch == '<' || ch.is_whitespace())
            .next()
            .map(str::trim)
            .filter(|value| !value.is_empty())?;
        let kind_name = match kind {
            DeclKeywordKind::Function => "function",
            DeclKeywordKind::Struct => "struct",
            DeclKeywordKind::Enum => "enum",
            DeclKeywordKind::Trait => "trait",
            DeclKeywordKind::Let => return None,
        };
        return Some((kind_name.to_string(), name.to_string(), name_start));
    }

    if raw_line.contains("test \"") {
        let prefix_start = raw_line.find("test \"")?;
        let start = prefix_start + "test \"".len();
        let tail = &raw_line[start..];
        let end = tail.find('"')?;
        return Some(("test".to_string(), tail[..end].to_string(), start));
    }

    None
}

fn parse_let_symbol(raw_line: &str) -> Option<(String, usize)> {
    let start = raw_line.find("let ")? + 4;
    let tail = &raw_line[start..];
    let name = tail
        .split(|ch: char| ch == ':' || ch == '=' || ch.is_whitespace())
        .next()
        .map(str::trim)
        .filter(|value| !value.is_empty())?;
    Some((name.to_string(), start))
}

fn first_decl_keyword(raw_line: &str) -> Option<(DeclKeywordKind, usize, usize)> {
    let patterns = [
        ("struct ", DeclKeywordKind::Struct),
        ("enum ", DeclKeywordKind::Enum),
        ("trait ", DeclKeywordKind::Trait),
        ("let ", DeclKeywordKind::Let),
        ("fn ", DeclKeywordKind::Function),
    ];
    let mut best = None::<(DeclKeywordKind, usize, usize)>;
    for (needle, kind) in patterns {
        let Some(col) = raw_line.find(needle) else {
            continue;
        };
        if col > 0 {
            let prev = raw_line.as_bytes()[col - 1];
            if is_ident_byte(prev) {
                continue;
            }
        }
        match best {
            Some((_, best_col, _)) if best_col <= col => {}
            _ => best = Some((kind, col, needle.len())),
        }
    }
    best
}

#[cfg(test)]
fn symbol_spans_identifier_tokens(source: &str, symbol: &str) -> Vec<(usize, usize, usize)> {
    let mut spans = Vec::new();
    if symbol.is_empty() {
        return spans;
    }
    for (line_idx, line) in source.lines().enumerate() {
        let bytes = line.as_bytes();
        let mut i = 0usize;
        let mut in_string = false;
        while i < bytes.len() {
            let byte = bytes[i];
            if in_string {
                if byte == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if byte == b'"' {
                    in_string = false;
                }
                i += 1;
                continue;
            }
            if byte == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                break;
            }
            if byte == b'"' {
                in_string = true;
                i += 1;
                continue;
            }
            if is_ident_byte(byte) {
                let start = i;
                let mut end = i + 1;
                while end < bytes.len() && is_ident_byte(bytes[end]) {
                    end += 1;
                }
                if &line[start..end] == symbol {
                    spans.push((line_idx, start, symbol.len()));
                }
                i = end;
                continue;
            }
            i += 1;
        }
    }
    spans
}

fn replace_symbol_identifier_tokens(source: &str, from: &str, to: &str) -> (String, usize) {
    if from == to || from.is_empty() {
        return (source.to_string(), 0);
    }

    let mut out = String::with_capacity(source.len());
    let mut replacements = 0usize;
    let bytes = source.as_bytes();
    let mut i = 0usize;
    let mut in_string = false;
    let mut in_comment = false;

    while i < bytes.len() {
        let byte = bytes[i];
        if in_comment {
            out.push(byte as char);
            if byte == b'\n' {
                in_comment = false;
            }
            i += 1;
            continue;
        }
        if in_string {
            out.push(byte as char);
            if byte == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if byte == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if byte == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            out.push('/');
            out.push('/');
            in_comment = true;
            i += 2;
            continue;
        }
        if byte == b'"' {
            out.push('"');
            in_string = true;
            i += 1;
            continue;
        }
        if is_ident_byte(byte) {
            let start = i;
            let mut end = i + 1;
            while end < bytes.len() && is_ident_byte(bytes[end]) {
                end += 1;
            }
            let token = &source[start..end];
            if token == from {
                out.push_str(to);
                replacements += 1;
            } else {
                out.push_str(token);
            }
            i = end;
            continue;
        }

        out.push(byte as char);
        i += 1;
    }

    (out, replacements)
}

fn symbol_range(line: usize, col: usize, len: usize) -> Value {
    json!({
        "start": {"line": line, "character": col},
        "end": {"line": line, "character": col + len},
    })
}

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.'
}

fn completion_kind(kind: &str) -> usize {
    match kind {
        "function" | "rpc" => 3,
        "struct" | "enum" | "trait" => 7,
        "variable" => 6,
        _ => 1,
    }
}

fn collect_semantic_tokens(source: &str) -> Vec<(usize, usize, usize, usize)> {
    let mut out = Vec::new();
    let keyword_tokens = [
        "host", "pure", "device", "kernel", "async", "unsafe", "pub", "pubext", "ext", "fn",
        "struct", "enum", "trait", "let", "return", "if", "else", "while", "match", "test", "rpc",
        "mod", "use", "const", "static", "defer", "requires", "ensures",
    ];
    for (line, raw) in source.lines().enumerate() {
        let trimmed = raw.trim_start();
        let leading = raw.len() - trimmed.len();

        if trimmed.starts_with("//") {
            out.push((line, leading, trimmed.len(), 8));
            continue;
        }

        for word in keyword_tokens {
            for (col, len) in symbol_spans_in_line(raw, word) {
                out.push((line, col, len, 0));
            }
        }
        if let Some((kind, col, len)) = first_decl_keyword(raw) {
            match kind {
                DeclKeywordKind::Function => {
                    if let Some((_, name, name_col)) = parse_decl_symbol(raw) {
                        out.push((line, name_col, name.len(), 1));
                    }
                }
                DeclKeywordKind::Struct => {
                    if let Some((_, name, name_col)) = parse_decl_symbol(raw) {
                        out.push((line, name_col, name.len(), 2));
                    }
                }
                DeclKeywordKind::Enum => {
                    if let Some((_, name, name_col)) = parse_decl_symbol(raw) {
                        out.push((line, name_col, name.len(), 3));
                    }
                }
                DeclKeywordKind::Trait => {
                    if let Some((_, name, name_col)) = parse_decl_symbol(raw) {
                        out.push((line, name_col, name.len(), 4));
                    }
                }
                DeclKeywordKind::Let => {
                    let _ = (col, len);
                    if let Some((name, name_col)) = parse_let_symbol(raw) {
                        out.push((line, name_col, name.len(), 5));
                    }
                }
            }
        }

        let mut cursor = 0usize;
        while let Some(idx) = raw[cursor..].find('"') {
            let start = cursor + idx;
            let Some(rel_end) = raw[start + 1..].find('"') else {
                break;
            };
            let end = start + rel_end + 2;
            out.push((line, start, end - start, 6));
            cursor = end;
        }

        for (idx, token) in raw.split_whitespace().enumerate() {
            if token.chars().all(|ch| ch.is_ascii_digit()) {
                let mut search_from = 0usize;
                for _ in 0..=idx {
                    let hit = raw[search_from..].find(token).unwrap_or(0);
                    search_from += hit;
                }
                out.push((line, search_from, token.len(), 7));
            }
        }
    }
    out
}

fn symbol_spans_in_line(line: &str, symbol: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    if symbol.is_empty() {
        return spans;
    }
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_string = false;
    while i < bytes.len() {
        let byte = bytes[i];
        if in_string {
            if byte == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if byte == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if byte == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            break;
        }
        if byte == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        if is_ident_byte(byte) {
            let start = i;
            let mut end = i + 1;
            while end < bytes.len() && is_ident_byte(bytes[end]) {
                end += 1;
            }
            if &line[start..end] == symbol {
                spans.push((start, symbol.len()));
            }
            i = end;
            continue;
        }
        i += 1;
    }
    spans
}

fn to_lsp_diagnostic(diag: &diagnostics::Diagnostic) -> Value {
    let (start_line, start_col, end_line, end_col) = if let Some(span) = &diag.span {
        (
            span.start_line.saturating_sub(1),
            span.start_col.saturating_sub(1),
            span.end_line.saturating_sub(1),
            span.end_col.saturating_sub(1),
        )
    } else {
        (0, 0, 0, 1)
    };
    let related_information = diag
        .labels
        .iter()
        .filter_map(|label| {
            let span = label.span.as_ref()?;
            let path = diag.path.as_ref()?;
            Some(json!({
                "location": {
                    "uri": path_to_uri(Path::new(path)),
                    "range": {
                        "start": {
                            "line": span.start_line.saturating_sub(1),
                            "character": span.start_col.saturating_sub(1),
                        },
                        "end": {
                            "line": span.end_line.saturating_sub(1),
                            "character": span.end_col.saturating_sub(1),
                        }
                    }
                },
                "message": label.message
            }))
        })
        .collect::<Vec<_>>();
    let mut message = diag.message.clone();
    if let Some(help) = &diag.help {
        message.push_str("\nhelp: ");
        message.push_str(help);
    }
    let explain = diag
        .catalog_key
        .as_deref()
        .or(diag.code.as_deref())
        .map(resolve_diagnostic_explain);
    json!({
        "range": {
            "start": {"line": start_line, "character": start_col},
            "end": {"line": end_line, "character": end_col},
        },
        "severity": severity_to_lsp(&diag.severity),
        "message": message,
        "code": diag.code,
        "source": "fozzy",
        "relatedInformation": related_information,
        "codeDescription": diag.code.as_ref().map(|code| json!({"href": format!("https://fozzylang.dev/diagnostics/{code}")})),
        "data": {
            "schemaVersion": LSP_DIAGNOSTIC_DATA_SCHEMA_VERSION,
            "code": diag.code.clone(),
            "catalogKey": diag.catalog_key.clone(),
            "family": explain.as_ref().map(|value| value.family.clone()),
            "rootCause": explain.as_ref().map(|value| value.root_cause.clone()),
            "likelyFix": explain.as_ref().map(|value| value.likely_fix.clone()),
            "nextCommand": explain.as_ref().map(|value| value.next_command.clone()),
            "explainCommand": explain.as_ref().map(|value| value.explain_command.clone()),
            "path": diag.path.clone(),
            "help": diag.help.clone(),
            "fix": diag.fix.clone(),
            "notes": diag.notes.clone(),
            "suggestedFixes": diag.suggested_fixes.clone(),
            "snippet": diag.snippet.clone(),
            "labels": diag.labels.clone(),
        }
    })
}

fn severity_to_lsp(severity: &diagnostics::Severity) -> u8 {
    match severity {
        diagnostics::Severity::Error => 1,
        diagnostics::Severity::Warning => 2,
        diagnostics::Severity::Note => 3,
    }
}

fn workspace_doc<'a>(ws: &'a WorkspaceState, uri: &str) -> Result<&'a Document> {
    ws.docs
        .get(uri)
        .ok_or_else(|| anyhow!("document is not open: {uri}"))
}

fn all_workspace_docs(ws: &WorkspaceState) -> Result<Vec<Document>> {
    if !ws.docs.is_empty() {
        return Ok(ws
            .docs
            .values()
            .filter(|doc| is_supported_lsp_path(&doc.path))
            .cloned()
            .collect::<Vec<_>>());
    }
    let root = ws
        .root
        .as_ref()
        .ok_or_else(|| anyhow!("workspace root is not set"))?;
    let mut out = Vec::new();
    collect_docs_recursive(root, &mut out)?;
    Ok(out)
}

fn collect_docs_recursive(dir: &Path, out: &mut Vec<Document>) -> Result<()> {
    let entries = std::fs::read_dir(dir)
        .with_context(|| format!("failed reading workspace dir: {}", dir.display()))?;
    let mut materialized = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| "failed iterating workspace entry".to_string())?;
        materialized.push(entry.path());
    }
    materialized.sort();

    for path in materialized {
        let file_type = std::fs::metadata(&path)
            .map(|meta| meta.file_type())
            .with_context(|| format!("failed reading file type for {}", path.display()))?;
        if file_type.is_dir() {
            let name = path
                .file_name()
                .and_then(|v| v.to_str())
                .unwrap_or_default();
            if matches!(name, ".git" | "target" | "vendor" | ".fz") {
                continue;
            }
            collect_docs_recursive(&path, out)?;
            continue;
        }
        if path.extension().and_then(|v| v.to_str()) != Some("fzy") {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("failed reading file: {}", path.display()))?;
        out.push(Document {
            path,
            version: 0,
            text,
        });
    }
    Ok(())
}

fn is_supported_lsp_path(path: &Path) -> bool {
    path.extension().and_then(|value| value.to_str()) == Some("fzy")
}

fn read_lsp_message(reader: &mut dyn BufRead) -> Result<Option<Value>> {
    let mut content_length = None::<usize>;
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            return Ok(None);
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        if let Some(value) = line.strip_prefix("Content-Length:") {
            let parsed = value
                .trim()
                .parse::<usize>()
                .context("invalid Content-Length header")?;
            content_length = Some(parsed);
        }
    }

    let len = content_length.ok_or_else(|| anyhow!("missing Content-Length header"))?;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    let value = serde_json::from_slice::<Value>(&payload).context("invalid JSON-RPC payload")?;
    Ok(Some(value))
}

fn write_lsp_message(writer: &mut dyn Write, value: &Value) -> Result<()> {
    let payload = serde_json::to_vec(value)?;
    write!(writer, "Content-Length: {}\r\n\r\n", payload.len())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

fn request_position(params: &Value) -> Result<(String, usize, usize)> {
    let uri = params
        .get("textDocument")
        .and_then(|td| td.get("uri"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing textDocument.uri"))?
        .to_string();
    let line = params
        .get("position")
        .and_then(|p| p.get("line"))
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("missing position.line"))? as usize;
    let character = params
        .get("position")
        .and_then(|p| p.get("character"))
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("missing position.character"))? as usize;
    Ok((uri, line, character))
}

fn apply_incremental_changes(text: &mut String, changes: &[Value]) -> Result<()> {
    for change in changes {
        let replacement = change
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let Some(range) = change.get("range") else {
            *text = replacement.to_string();
            continue;
        };
        let start_line = range
            .get("start")
            .and_then(|v| v.get("line"))
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("change.range.start.line missing"))?
            as usize;
        let start_char = range
            .get("start")
            .and_then(|v| v.get("character"))
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("change.range.start.character missing"))?
            as usize;
        let end_line = range
            .get("end")
            .and_then(|v| v.get("line"))
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("change.range.end.line missing"))?
            as usize;
        let end_char = range
            .get("end")
            .and_then(|v| v.get("character"))
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("change.range.end.character missing"))?
            as usize;

        let start = line_char_to_byte_index(text, start_line, start_char)?;
        let end = line_char_to_byte_index(text, end_line, end_char)?;
        text.replace_range(start..end, replacement);
    }
    Ok(())
}

fn line_char_to_byte_index(text: &str, line: usize, character: usize) -> Result<usize> {
    let mut byte_idx = 0usize;
    for (line_idx, row) in text.split_inclusive('\n').enumerate() {
        if line_idx == line {
            let row_without_newline = row.strip_suffix('\n').unwrap_or(row);
            let mut utf16 = 0usize;
            for (idx, ch) in row_without_newline.char_indices() {
                if utf16 >= character {
                    return Ok(byte_idx + idx);
                }
                utf16 += ch.len_utf16();
            }
            return Ok(byte_idx + row_without_newline.len());
        }
        byte_idx += row.len();
    }

    if line == text.lines().count() {
        return Ok(text.len());
    }
    bail!("line index out of range: {line}");
}

fn resolve_source(path: &Path) -> Result<ResolvedSource> {
    if path.is_file() {
        if !is_supported_lsp_path(path) {
            bail!(
                "expected a `.fzy` source file or a project directory, got file: {}",
                path.display()
            );
        }
        return Ok(ResolvedSource {
            source_path: path.to_path_buf(),
        });
    }
    if !path.is_dir() {
        bail!(
            "path is neither a source file nor a project directory: {}",
            path.display()
        );
    }
    let manifest_path = path.join("fozzy.toml");
    let manifest_text = std::fs::read_to_string(&manifest_path)
        .with_context(|| format!("missing manifest: {}", manifest_path.display()))?;
    let manifest = manifest::load(&manifest_text).context("failed parsing fozzy.toml")?;
    manifest
        .validate()
        .map_err(|error| anyhow!("invalid fozzy.toml: {error}"))?;
    let relative = manifest
        .target
        .lib
        .as_ref()
        .map(|target| target.path.as_str())
        .or_else(|| manifest.primary_bin_path())
        .ok_or_else(|| {
            anyhow!(
                "no [target.lib] or [[target.bin]] entry in {} for source resolution",
                manifest_path.display()
            )
        })?;
    Ok(ResolvedSource {
        source_path: path.join(relative),
    })
}

#[derive(Debug, Clone)]
struct ResolvedSource {
    source_path: PathBuf,
}

fn path_to_uri(path: &Path) -> String {
    format!("file://{}", path.to_string_lossy())
}

fn uri_to_path(uri: &str) -> Option<PathBuf> {
    let raw = uri.strip_prefix("file://")?;
    Some(PathBuf::from(raw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn incremental_edit_applies_range() {
        let mut text = "fn main() -> i32 {\n    let value = 1\n    return value\n}\n".to_string();
        let changes = vec![json!({
            "range": {
                "start": {"line": 1, "character": 8},
                "end": {"line": 1, "character": 13}
            },
            "text": "answer"
        })];
        apply_incremental_changes(&mut text, &changes).expect("edit should apply");
        assert!(text.contains("let answer = 1"));
    }

    #[test]
    fn symbol_and_reference_scan_finds_occurrences() {
        let source =
            "fn ping() -> i32 {\n    let ping_count = 1\n    ping()\n    return ping_count\n}\n";
        let spans = symbol_spans_identifier_tokens(source, "ping");
        assert!(spans.len() >= 2);
        let defs = collect_symbol_occurrences(source, Path::new("/tmp/t.fzy"));
        assert!(defs.iter().any(|entry| entry.name == "ping"));
    }

    #[test]
    fn semantic_tokens_emit_stable_data() {
        let source = "// comment\nfn main() -> i32 {\n    let n = 42\n    return n\n}\n";
        let tokens = collect_semantic_tokens(source);
        assert!(!tokens.is_empty());
        assert!(tokens.iter().any(|entry| entry.3 == 8));
        assert!(tokens.iter().any(|entry| entry.3 == 1));
        assert!(tokens.iter().any(|entry| entry.3 == 7));
    }

    #[test]
    fn semantic_tokens_cover_gpu_execution_space_keywords() {
        let source = "host fn boot() -> i32 { return 0 }\ndevice fn helper(x: i32) -> i32 { return x }\nkernel fn launch() -> void {}\n";
        let tokens = collect_semantic_tokens(source);
        assert!(tokens
            .iter()
            .any(|entry| entry.0 == 0 && entry.1 == 0 && entry.3 == 0));
        assert!(tokens
            .iter()
            .any(|entry| entry.0 == 1 && entry.1 == 0 && entry.3 == 0));
        assert!(tokens
            .iter()
            .any(|entry| entry.0 == 2 && entry.1 == 0 && entry.3 == 0));
        assert!(tokens.iter().any(|entry| entry.3 == 1));
    }

    #[test]
    fn lsp_rejects_requests_after_shutdown() {
        let mut ws = WorkspaceState {
            shutting_down: true,
            ..WorkspaceState::default()
        };
        let mut out = Vec::<u8>::new();
        let msg = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "textDocument/hover",
            "params": {}
        });
        handle_lsp_message(&mut ws, &msg, &mut out).expect("message handling should succeed");
        let framed = decode_lsp_frame(&out).expect("frame should decode");
        assert_eq!(framed.get("id").and_then(Value::as_i64), Some(7));
        assert_eq!(
            framed
                .get("error")
                .and_then(|v| v.get("code"))
                .and_then(Value::as_i64),
            Some(-32600)
        );
    }

    #[test]
    fn workspace_doc_walk_is_stably_sorted() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("fozzylang-lsp-doc-sort-{suffix}"));
        std::fs::create_dir_all(root.join("z")).expect("subdir z");
        std::fs::create_dir_all(root.join("a")).expect("subdir a");
        std::fs::write(root.join("z/zeta.fzy"), "fn z() -> i32 { return 0 }\n").expect("zeta");
        std::fs::write(root.join("a/alpha.fzy"), "fn a() -> i32 { return 0 }\n").expect("alpha");
        std::fs::write(root.join("m.fzy"), "fn m() -> i32 { return 0 }\n").expect("mid");

        let mut out = Vec::new();
        collect_docs_recursive(&root, &mut out).expect("walk should succeed");
        let names: Vec<String> = out
            .iter()
            .map(|doc| doc.path.display().to_string())
            .collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn rename_is_scope_aware_for_shadowed_bindings() {
        let uri = "file:///tmp/scope-aware-rename.fzy";
        let text = "fn main() -> i32 {\n    let value = 1\n    if true {\n        let value = 2\n        return value\n    }\n    return value\n}\n";
        let mut ws = WorkspaceState::default();
        ws.docs.insert(
            uri.to_string(),
            Document {
                path: PathBuf::from("/tmp/scope-aware-rename.fzy"),
                version: 1,
                text: text.to_string(),
            },
        );
        let params = json!({
            "textDocument": {"uri": uri},
            "position": {"line": 1, "character": 9},
            "newName": "answer"
        });
        let edit = lsp_rename(&ws, &params).expect("rename should succeed");
        let edits = edit
            .get("changes")
            .and_then(|changes| changes.get(uri))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let replaced_lines = edits
            .iter()
            .filter_map(|item| {
                item.get("range")
                    .and_then(|range| range.get("start"))
                    .and_then(|start| start.get("line"))
                    .and_then(Value::as_u64)
            })
            .collect::<Vec<_>>();
        assert!(replaced_lines.contains(&1));
        assert!(replaced_lines.contains(&6));
        assert!(!replaced_lines.contains(&3));
        assert!(!replaced_lines.contains(&4));
    }

    #[test]
    fn signature_help_and_inlay_hints_use_function_signature() {
        let uri = "file:///tmp/signature-help.fzy";
        let text = "fn add(left: i32, right: i32) -> i32 {\n    return left + right\n}\nfn main() -> i32 {\n    return add(1, 2)\n}\n";
        let mut ws = WorkspaceState::default();
        ws.docs.insert(
            uri.to_string(),
            Document {
                path: PathBuf::from("/tmp/signature-help.fzy"),
                version: 1,
                text: text.to_string(),
            },
        );
        let signature = lsp_signature_help(
            &ws,
            &json!({
                "textDocument": {"uri": uri},
                "position": {"line": 4, "character": 17}
            }),
        )
        .expect("signature help should succeed");
        assert_eq!(
            signature
                .get("signatures")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(1)
        );
        let hints = lsp_inlay_hints(
            &ws,
            &json!({
                "textDocument": {"uri": uri},
                "range": {
                    "start": {"line": 0, "character": 0},
                    "end": {"line": 10, "character": 0}
                }
            }),
        )
        .expect("inlay hints should succeed");
        let hint_items = hints.as_array().cloned().unwrap_or_default();
        let labels = hint_items
            .iter()
            .filter_map(|hint| hint.get("label").and_then(Value::as_str))
            .collect::<Vec<_>>();
        assert!(labels.iter().any(|label| label.contains("left:")));
        assert!(labels.iter().any(|label| label.contains("right:")));
    }

    #[test]
    fn hover_and_inlay_include_inferred_variable_types() {
        let uri = "file:///tmp/inferred-types.fzy";
        let text = "fn main() -> i32 {\n    let value = 1\n    return value\n}\n";
        let mut ws = WorkspaceState::default();
        ws.docs.insert(
            uri.to_string(),
            Document {
                path: PathBuf::from("/tmp/inferred-types.fzy"),
                version: 1,
                text: text.to_string(),
            },
        );

        let hover = lsp_hover_at_position(
            &ws,
            &json!({
                "textDocument": {"uri": uri},
                "position": {"line": 2, "character": 12}
            }),
        )
        .expect("hover should succeed");
        let hover_value = hover
            .get("contents")
            .and_then(|v| v.get("value"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        assert!(hover_value.contains("let value: i32"));

        let hints = lsp_inlay_hints(
            &ws,
            &json!({
                "textDocument": {"uri": uri},
                "range": {
                    "start": {"line": 0, "character": 0},
                    "end": {"line": 10, "character": 0}
                }
            }),
        )
        .expect("inlay hints should succeed");
        let hint_items = hints.as_array().cloned().unwrap_or_default();
        let labels = hint_items
            .iter()
            .filter_map(|hint| hint.get("label").and_then(Value::as_str))
            .collect::<Vec<_>>();
        assert!(labels.iter().any(|label| label == &": i32"));
    }

    #[test]
    fn diagnostics_for_project_file_match_project_aware_pipeline() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("fozzylang-lsp-project-diag-{suffix}"));
        std::fs::create_dir_all(root.join("src/model")).expect("project dir should be created");
        std::fs::write(
            root.join("fozzy.toml"),
            "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n\n[[target.bin]]\nname=\"demo\"\npath=\"src/main.fzy\"\n",
        )
        .expect("manifest should be written");
        std::fs::write(
            root.join("src/main.fzy"),
            "mod model;\nfn main() -> i32 {\n    model.preflight();\n    return 0\n}\n",
        )
        .expect("main should be written");
        std::fs::write(
            root.join("src/model/mod.fzy"),
            "fn preflight() -> i32 {\n    return 0\n}\n",
        )
        .expect("model module should be written");

        let diagnostics = diagnostics_for_path(&root).expect("project diagnostics should succeed");
        assert_eq!(diagnostics.get("ok").and_then(Value::as_bool), Some(true));
        let items = diagnostics
            .get("diagnostics")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert!(
            items.iter().all(|item| {
                let message = item
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                !message.contains("unresolved call target")
            }),
            "expected project-aware diagnostics without false unresolved calls, got {items:?}"
        );

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn lsp_diagnostic_data_includes_catalog_key() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos();
        let source = std::env::temp_dir().join(format!("fozzylang-lsp-catalog-key-{suffix}.fzy"));
        std::fs::write(
            &source,
            "fn main() -> i32 {\n    let value: i32 = \"oops\"\n    return value\n}\n",
        )
        .expect("source should be written");
        let diagnostics = diagnostics_for_path(&source).expect("diagnostics should succeed");
        let items = diagnostics
            .get("diagnostics")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert!(items.iter().any(|item| {
            item.get("catalog_key")
                .and_then(Value::as_str)
                .is_some_and(|key| key == "verifier.grouped_type_error")
        }));
        let grouped = items
            .iter()
            .find(|item| {
                item.get("catalog_key")
                    .and_then(Value::as_str)
                    .is_some_and(|key| key == "verifier.grouped_type_error")
            })
            .cloned()
            .expect("grouped type diagnostic should be present");
        let lsp_payload = serde_json::from_value::<diagnostics::Diagnostic>(grouped)
            .map(|diag| to_lsp_diagnostic(&diag))
            .expect("grouped type diagnostic should convert to lsp");
        assert_eq!(
            lsp_payload
                .get("data")
                .and_then(|data| data.get("schemaVersion"))
                .and_then(Value::as_str),
            Some(LSP_DIAGNOSTIC_DATA_SCHEMA_VERSION)
        );
        assert_eq!(
            lsp_payload
                .get("data")
                .and_then(|data| data.get("catalogKey"))
                .and_then(Value::as_str),
            Some("verifier.grouped_type_error")
        );
        assert_eq!(
            lsp_payload
                .get("data")
                .and_then(|data| data.get("explainCommand"))
                .and_then(Value::as_str),
            Some("fz explain verifier.grouped_type_error")
        );
        assert_eq!(
            lsp_payload
                .get("data")
                .and_then(|data| data.get("family"))
                .and_then(Value::as_str),
            Some("verifier")
        );
        let _ = std::fs::remove_file(source);
    }

    #[test]
    fn lsp_parser_diagnostic_data_includes_explain_contract() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos();
        let source = std::env::temp_dir().join(format!("fozzylang-lsp-parser-schema-{suffix}.fzy"));
        std::fs::write(&source, "fn main( -> i32 {\n    return 0\n}\n")
            .expect("source should be written");
        let diagnostics = diagnostics_for_path(&source).expect("diagnostics should succeed");
        let items = diagnostics
            .get("diagnostics")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let parser = items
            .iter()
            .find(|item| {
                item.get("catalog_key")
                    .and_then(Value::as_str)
                    .is_some_and(|key| key.starts_with("parser."))
            })
            .cloned()
            .expect("parser diagnostic should be present");
        let lsp_payload = serde_json::from_value::<diagnostics::Diagnostic>(parser)
            .map(|diag| to_lsp_diagnostic(&diag))
            .expect("parser diagnostic should convert to lsp");
        assert_eq!(
            lsp_payload
                .get("data")
                .and_then(|data| data.get("schemaVersion"))
                .and_then(Value::as_str),
            Some(LSP_DIAGNOSTIC_DATA_SCHEMA_VERSION)
        );
        assert_eq!(
            lsp_payload
                .get("data")
                .and_then(|data| data.get("family"))
                .and_then(Value::as_str),
            Some("parser")
        );
        assert!(lsp_payload
            .get("data")
            .and_then(|data| data.get("explainCommand"))
            .and_then(Value::as_str)
            .is_some_and(|value| value.starts_with("fz explain parser.")));
        let _ = std::fs::remove_file(source);
    }

    #[test]
    fn lsp_capability_diagnostic_data_includes_explain_contract() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos();
        let source =
            std::env::temp_dir().join(format!("fozzylang-lsp-capability-schema-{suffix}.fzy"));
        std::fs::write(
            &source,
            "fn main() -> i32 {\n    discard proc.spawn(\"echo\", list.new())\n    return 0\n}\n",
        )
        .expect("source should be written");
        let diagnostics = diagnostics_for_path(&source).expect("diagnostics should succeed");
        let items = diagnostics
            .get("diagnostics")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let capability = items
            .iter()
            .find(|item| {
                item.get("catalog_key")
                    .and_then(Value::as_str)
                    .is_some_and(|key| {
                        key == "verifier.missing_required_capability"
                            || key == "verifier.function_missing_required_capability"
                    })
            })
            .cloned()
            .expect("capability diagnostic should be present");
        let lsp_payload = serde_json::from_value::<diagnostics::Diagnostic>(capability)
            .map(|diag| to_lsp_diagnostic(&diag))
            .expect("capability diagnostic should convert to lsp");
        assert_eq!(
            lsp_payload
                .get("data")
                .and_then(|data| data.get("schemaVersion"))
                .and_then(Value::as_str),
            Some(LSP_DIAGNOSTIC_DATA_SCHEMA_VERSION)
        );
        assert_eq!(
            lsp_payload
                .get("data")
                .and_then(|data| data.get("family"))
                .and_then(Value::as_str),
            Some("verifier")
        );
        assert_eq!(
            lsp_payload
                .get("data")
                .and_then(|data| data.get("nextCommand"))
                .and_then(Value::as_str),
            Some("fz verify <path> --json")
        );
        let _ = std::fs::remove_file(source);
    }

    #[test]
    fn did_open_non_fzy_document_clears_diagnostics_without_tracking_doc() {
        let uri = "file:///tmp/foreign.rs";
        let mut ws = WorkspaceState::default();
        let mut out = Vec::<u8>::new();
        let msg = json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": uri,
                    "languageId": "rust",
                    "version": 1,
                    "text": "fn main() {}\n"
                }
            }
        });

        handle_lsp_message(&mut ws, &msg, &mut out).expect("non-fzy open should succeed");
        assert!(!ws.docs.contains_key(uri));
        let framed = decode_lsp_frame(&out).expect("frame should decode");
        assert_eq!(
            framed.get("method").and_then(Value::as_str),
            Some("textDocument/publishDiagnostics")
        );
        assert_eq!(
            framed
                .get("params")
                .and_then(|params| params.get("diagnostics"))
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(0)
        );
    }

    #[test]
    fn did_close_publishes_empty_diagnostics() {
        let uri = "file:///tmp/close-clear.fzy";
        let mut ws = WorkspaceState::default();
        ws.docs.insert(
            uri.to_string(),
            Document {
                path: PathBuf::from("/tmp/close-clear.fzy"),
                version: 1,
                text: "fn main() -> i32 { return 0 }\n".to_string(),
            },
        );
        let mut out = Vec::<u8>::new();
        let msg = json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didClose",
            "params": {"textDocument": {"uri": uri}}
        });

        handle_lsp_message(&mut ws, &msg, &mut out).expect("close should succeed");
        assert!(!ws.docs.contains_key(uri));
        let framed = decode_lsp_frame(&out).expect("frame should decode");
        assert_eq!(
            framed
                .get("params")
                .and_then(|params| params.get("diagnostics"))
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(0)
        );
    }

    #[test]
    fn document_workspace_symbol_and_code_action_are_available() {
        let uri = "file:///tmp/document-symbol.fzy";
        let text = "fn ping() -> i32 {\n    let value = 1\n    return value\n}\n";
        let mut ws = WorkspaceState::default();
        ws.docs.insert(
            uri.to_string(),
            Document {
                path: PathBuf::from("/tmp/document-symbol.fzy"),
                version: 1,
                text: text.to_string(),
            },
        );

        let doc_symbols = lsp_document_symbol(&ws, &json!({"textDocument": {"uri": uri}}))
            .expect("document symbols should succeed");
        assert!(doc_symbols
            .as_array()
            .is_some_and(|items| !items.is_empty()));

        let ws_symbols = lsp_workspace_symbol(&ws, &json!({"query": "ping"}))
            .expect("workspace symbols should succeed");
        assert!(ws_symbols.as_array().is_some_and(|items| !items.is_empty()));

        let actions = lsp_code_action(
            &ws,
            &json!({
                "textDocument": {"uri": uri},
                "context": {
                    "diagnostics": [{
                        "message": "expected `;` after statement",
                        "range": {
                            "start": {"line": 1, "character": 17},
                            "end": {"line": 1, "character": 17}
                        }
                    }]
                }
            }),
        )
        .expect("code actions should succeed");
        assert!(actions.as_array().is_some_and(|items| !items.is_empty()));
    }

    #[test]
    fn workspace_symbols_include_project_modules_for_open_root_doc() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("fozzylang-lsp-project-symbols-{suffix}"));
        std::fs::create_dir_all(root.join("src/model")).expect("project dir should be created");
        std::fs::write(
            root.join("fozzy.toml"),
            "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n\n[[target.bin]]\nname=\"demo\"\npath=\"src/main.fzy\"\n",
        )
        .expect("manifest should be written");
        let main_path = root.join("src/main.fzy");
        std::fs::write(
            &main_path,
            "mod model;\nfn main() -> i32 {\n    return model.helper()\n}\n",
        )
        .expect("main should be written");
        std::fs::write(
            root.join("src/model/mod.fzy"),
            "fn helper() -> i32 {\n    return 7\n}\n",
        )
        .expect("model module should be written");

        let mut ws = WorkspaceState::default();
        ws.docs.insert(
            path_to_uri(&main_path),
            Document {
                path: main_path.clone(),
                version: 1,
                text: "mod model;\nfn main() -> i32 {\n    return model.helper()\n}\n".to_string(),
            },
        );

        let ws_symbols = lsp_workspace_symbol(&ws, &json!({"query": "helper"}))
            .expect("workspace symbols should succeed");
        assert!(ws_symbols.as_array().is_some_and(|items| {
            items.iter().any(|item| {
                item.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|name| name == "helper")
            })
        }));

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn document_symbols_and_hover_preserve_execution_space_details() {
        let uri = "file:///tmp/gpu-execution-space.fzy";
        let text = "host fn boot() -> i32 {\n    return helper(1)\n}\ndevice fn helper(x: i32) -> i32 {\n    return x\n}\nkernel fn launch() -> void {}\n";
        let mut ws = WorkspaceState::default();
        ws.docs.insert(
            uri.to_string(),
            Document {
                path: PathBuf::from("/tmp/gpu-execution-space.fzy"),
                version: 1,
                text: text.to_string(),
            },
        );

        let doc_symbols = lsp_document_symbol(&ws, &json!({"textDocument": {"uri": uri}}))
            .expect("document symbols should succeed");
        let details = doc_symbols
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|item| {
                item.get("detail")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .collect::<Vec<_>>();
        assert!(details
            .iter()
            .any(|detail| detail.starts_with("host fn boot")));
        assert!(details
            .iter()
            .any(|detail| detail.starts_with("device fn helper")));
        assert!(details
            .iter()
            .any(|detail| detail.starts_with("kernel fn launch")));

        let hover = lsp_hover_at_position(
            &ws,
            &json!({
                "textDocument": {"uri": uri},
                "position": {"line": 3, "character": 11}
            }),
        )
        .expect("hover should succeed");
        let hover_value = hover
            .get("contents")
            .and_then(|v| v.get("value"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        assert!(hover_value.contains("device fn helper(x: i32) -> i32"));
    }

    #[test]
    fn completion_includes_gpu_execution_space_keywords() {
        let uri = "file:///tmp/gpu-completion.fzy";
        let text = "host fn main() -> i32 {\n    return 0\n}\n";
        let mut ws = WorkspaceState::default();
        ws.docs.insert(
            uri.to_string(),
            Document {
                path: PathBuf::from("/tmp/gpu-completion.fzy"),
                version: 1,
                text: text.to_string(),
            },
        );
        let completions = lsp_completion(
            &ws,
            &json!({
                "textDocument": {"uri": uri},
                "position": {"line": 0, "character": 0}
            }),
        )
        .expect("completion should succeed");
        let labels = completions
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|item| {
                item.get("label")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .collect::<Vec<_>>();
        assert!(labels.iter().any(|label| label == "host"));
        assert!(labels.iter().any(|label| label == "pure"));
        assert!(labels.iter().any(|label| label == "device"));
        assert!(labels.iter().any(|label| label == "kernel"));
    }

    #[test]
    fn cli_hover_and_definition_preserve_execution_space_details() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("fozzylang-lsp-gpu-cli-{suffix}"));
        std::fs::create_dir_all(root.join("src")).expect("project dir should exist");
        std::fs::write(
            root.join("fozzy.toml"),
            "[package]\nname=\"gpu_cli\"\nversion=\"0.1.0\"\n\n[[target.bin]]\nname=\"gpu_cli\"\npath=\"src/main.fzy\"\n",
        )
        .expect("manifest should be written");
        std::fs::write(
            root.join("src/main.fzy"),
            "use core.gpu;\ndevice fn helper(x: i32) -> i32 { return x }\nkernel fn ripple_ascii(output: GpuSlice<i32>) -> void { output[0] = helper(1) }\nhost fn main() -> i32 { return 0 }\n",
        )
        .expect("source should be written");

        let source = root.join("src/main.fzy");
        let def =
            definition_for_symbol(&source, "ripple_ascii").expect("definition should succeed");
        assert!(def.detail.starts_with("kernel fn ripple_ascii"));

        let hover = hover_for_symbol(&source, "helper").expect("hover should succeed");
        let signature = hover
            .get("signature")
            .and_then(Value::as_str)
            .unwrap_or_default();
        assert!(signature.starts_with("device fn helper"));

        let _ = std::fs::remove_dir_all(root);
    }

    fn decode_lsp_frame(bytes: &[u8]) -> Result<Value> {
        let text = String::from_utf8(bytes.to_vec())?;
        let marker = "\r\n\r\n";
        let split = text
            .find(marker)
            .ok_or_else(|| anyhow!("missing lsp frame delimiter"))?;
        let body = &text[(split + marker.len())..];
        Ok(serde_json::from_str(body)?)
    }
}

#[cfg(test)]
mod core_surface_tests {
    use super::*;

    #[test]
    fn core_capability_apis_support_hover_definition_signature_completion_and_references() {
        let path = PathBuf::from("/tmp/fz-core-surface-unsaved.fzy");
        let uri = path_to_uri(&path);
        let text = "use core.mem;\nfn main() -> i32 {\n    let p = mem.alloc_aligned(16, 64)\n    let mode = env.get(\"MODE\")\n    free(p)\n    return 0\n}\n";
        let mut ws = WorkspaceState::default();
        ws.docs.insert(
            uri.clone(),
            Document {
                path: path.clone(),
                version: 1,
                text: text.to_string(),
            },
        );
        let row = text.lines().nth(2).unwrap();
        let position = row.find("alloc_aligned").unwrap() + 3;
        let params =
            json!({"textDocument": {"uri": uri}, "position": {"line": 2, "character": position}});
        let hover = lsp_hover_at_position(&ws, &params).unwrap();
        assert!(
            hover["contents"]["value"]
                .as_str()
                .unwrap()
                .contains("mem.alloc_aligned(size: usize, alignment: usize) -> *mut u8"),
            "{hover}"
        );
        let definition = lsp_definition_at_position(&ws, &params).unwrap();
        let location = &definition.as_array().unwrap()[0];
        let target = uri_to_path(location["uri"].as_str().unwrap()).unwrap();
        assert_eq!(target.file_name().unwrap(), "mem.fzy");
        assert!(std::fs::read_to_string(target)
            .unwrap()
            .contains("fn alloc_aligned"));
        let signature = lsp_signature_help(&ws, &json!({"textDocument": {"uri": uri}, "position": {"line": 2, "character": row.find(',').unwrap() + 1}})).unwrap();
        assert_eq!(signature["activeParameter"], 1);
        assert!(signature["signatures"][0]["label"]
            .as_str()
            .unwrap()
            .contains("mem.alloc_aligned"));
        assert!(lsp_rename(&ws, &json!({"textDocument": {"uri": uri}, "position": {"line": 2, "character": position}, "newName": "renamed"})).is_err());
        let semantics = workspace_semantics(&ws, Some(&uri)).unwrap();
        let (id, _) = symbol_target_at_position(&semantics, &uri, 2, position).unwrap();
        assert!(locations_for_decl(&semantics, id)
            .iter()
            .any(|location| location["uri"] == uri));
        let builtin = lsp_hover_at_position(
            &ws,
            &json!({"textDocument": {"uri": uri}, "position": {"line": 3, "character": text.lines().nth(3).unwrap().find("env.get").unwrap() + 5}}),
        )
        .unwrap();
        assert!(
            builtin["contents"]["value"]
                .as_str()
                .unwrap()
                .contains("env.get"),
            "{builtin}"
        );

        let partial = "use core.mem;\nfn main() -> i32 {\n    let p = mem.al";
        ws.docs.insert(
            uri.clone(),
            Document {
                path,
                version: 2,
                text: partial.to_string(),
            },
        );
        let completion = lsp_completion(&ws, &json!({"textDocument": {"uri": uri}, "position": {"line": 2, "character": partial.lines().nth(2).unwrap().len()}})).unwrap();
        let items = completion["items"].as_array().unwrap();
        let aligned = items
            .iter()
            .find(|item| item["label"] == "alloc_aligned")
            .unwrap();
        assert_eq!(aligned["textEdit"]["newText"], "mem.alloc_aligned");
        assert_eq!(aligned["textEdit"]["range"]["start"]["character"], 12);
        assert!(!items
            .iter()
            .any(|item| item["label"] == "env.get" || item["label"] == "fn"));
    }

    #[test]
    fn core_lookup_ignores_strings_and_comments() {
        let names = core_surface::source_names(
            "// mem.alloc_aligned\nlet s = \"mem.alloc_zeroed\"\nmem.live_bytes()\n",
        );
        assert!(!names
            .iter()
            .any(|name| name.name == "mem.alloc_aligned" || name.name == "mem.alloc_zeroed"));
        assert!(names.iter().any(|name| name.name == "mem.live_bytes"));
    }
}

#[cfg(test)]
mod library_core_lsp_tests {
    use super::*;
    #[test]
    fn library_root_lsp_resolves_custom_target_path_and_core_api() {
        let suffix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("fz-library-lsp-{suffix}"));
        std::fs::create_dir_all(root.join("code")).unwrap();
        std::fs::write(root.join("fozzy.toml"), "[package]\nname=\"ide_lib\"\nversion=\"0.1.0\"\n[target.lib]\nname=\"ide_lib\"\npath=\"code/entry.fzy\"\n").unwrap();
        std::fs::write(
            root.join("code/entry.fzy"),
            "use core.mem;\npub fn answer() -> i32 { return 42 }\n",
        )
        .unwrap();
        assert!(hover_for_symbol(&root, "answer").unwrap()["signature"]
            .as_str()
            .unwrap()
            .contains("answer"));
        assert!(
            hover_for_symbol(&root, "mem.alloc_aligned").unwrap()["signature"]
                .as_str()
                .unwrap()
                .contains("usize")
        );
        assert!(definition_for_symbol(&root, "mem.alloc_aligned")
            .unwrap()
            .file
            .ends_with("mem.fzy"));
        std::fs::remove_dir_all(root).unwrap();
    }
}
