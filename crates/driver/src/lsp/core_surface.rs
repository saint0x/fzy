use super::*;
use sha2::{Digest, Sha256};
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone)]
pub(super) struct SourceName {
    pub name: String,
    pub line: usize,
    pub col: usize,
    pub len: usize,
}

// Lexer positions keep comments and string contents out of semantic lookup.
pub(super) fn source_names(source: &str) -> Vec<SourceName> {
    let tokens = parser::analyze_module(source, "references").identifiers;
    let lines = source.lines().collect::<Vec<_>>();
    let mut out = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        let first = &tokens[index];
        let mut name = first.name.clone();
        let mut end = first.col + first.len;
        while let Some(next) = tokens.get(index + 1) {
            if next.line != first.line
                || next.col != end + 1
                || lines
                    .get(first.line)
                    .and_then(|line| line.as_bytes().get(end))
                    != Some(&b'.')
            {
                break;
            }
            name.push('.');
            name.push_str(&next.name);
            end = next.col + next.len;
            index += 1;
        }
        out.push(SourceName {
            name,
            line: first.line,
            col: first.col,
            len: end - first.col,
        });
        index += 1;
    }
    out
}

fn cache_source(name: &str, extension: &str, source: &str) -> Result<PathBuf> {
    let digest = format!("{:x}", Sha256::digest(source.as_bytes()));
    let root = std::env::temp_dir().join("fz-lsp-core").join(digest);
    std::fs::create_dir_all(&root).context("failed creating embedded core source cache")?;
    let path = root.join(format!("{name}.{extension}"));
    if std::fs::read_to_string(&path).ok().as_deref() != Some(source) {
        let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
        std::fs::write(&temporary, source).context("failed caching embedded core source")?;
        std::fs::rename(&temporary, &path).context("failed publishing embedded core source")?;
    }
    Ok(path)
}

pub(super) fn semantic_files() -> Result<Vec<SemanticFile>> {
    static CACHE: OnceLock<Mutex<Option<Vec<SemanticFile>>>> = OnceLock::new();
    let mut cache = CACHE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .map_err(|_| anyhow!("embedded core semantic index lock is poisoned"))?;
    if let Some(files) = cache.as_ref() {
        return Ok(files.clone());
    }
    let mut files = Vec::new();
    let mut names = BTreeSet::new();
    for (namespace, source) in crate::pipeline::embedded_core_stdlib_modules() {
        let path = cache_source(namespace, "fzy", source)?;
        let mut file = build_semantic_file(&path, source);
        file.read_only = true;
        for decl in file.decls.iter_mut().filter(|decl| decl.scope_id == 0) {
            let local_name = decl.name.clone();
            decl.name = format!("{namespace}.{local_name}");
            names.insert(decl.name.clone());
            if let Some(signature) = &mut decl.signature {
                if let Some((params, ret)) = hir::runtime_call_signature(&decl.name) {
                    signature.params = params
                        .into_iter()
                        .enumerate()
                        .map(|(index, ty)| SignatureParam {
                            name: signature
                                .params
                                .get(index)
                                .map(|param| param.name.clone())
                                .unwrap_or_else(|| format!("arg{index}")),
                            ty: Some(ty.to_string()),
                        })
                        .collect();
                    signature.return_type = Some(ret.to_string());
                }
                decl.detail = signature_label_for_decl(decl);
            } else {
                decl.detail = decl.detail.replacen(&local_name, &decl.name, 1);
            }
        }
        files.push(file);
    }

    // Builtin namespaces have no source module. Generate a navigable reference
    // from the same signatures used by the type checker, rather than inventing stubs.
    let mut reference = String::from("# Compiler intrinsic signatures\n\n```fzy\n");
    let mut decls = Vec::new();
    for name in hir::runtime_intrinsic_names() {
        if name.contains(".__") || names.contains(*name) {
            continue;
        }
        let Some((params, ret)) = hir::runtime_call_signature(name) else {
            continue;
        };
        let signature = FunctionSignature {
            generics: Vec::new(),
            params: params
                .into_iter()
                .enumerate()
                .map(|(index, ty)| SignatureParam {
                    name: format!("arg{index}"),
                    ty: Some(ty.to_string()),
                })
                .collect(),
            return_type: Some(ret.to_string()),
        };
        let mut decl = SemanticDecl {
            rename_family: None,
            method_receiver: None,
            name: (*name).to_string(),
            kind: "function".to_string(),
            detail: format!("host fn {name}"),
            ty: None,
            line: reference.lines().count(),
            col: 3,
            len: name.len(),
            scope_id: 0,
            signature: Some(signature),
        };
        decl.detail = signature_label_for_decl(&decl);
        reference.push_str(decl.detail.strip_prefix("host ").unwrap_or(&decl.detail));
        reference.push('\n');
        decls.push(decl);
    }
    reference.push_str("```\n");
    let path = cache_source("intrinsics", "md", &reference)?;
    files.push(SemanticFile {
        path,
        read_only: true,
        source_names: vec![],
        decls,
        refs: vec![],
    });
    *cache = Some(files.clone());
    Ok(files)
}

pub(super) fn definition(symbol: &str) -> Result<Option<LspSymbol>> {
    for file in semantic_files()? {
        for decl in file.decls {
            if decl.scope_id == 0 && decl.name == symbol {
                return Ok(Some(LspSymbol {
                    symbol: decl.name,
                    kind: decl.kind,
                    file: file.path.display().to_string(),
                    line: decl.line + 1,
                    col: decl.col + 1,
                    detail: decl.detail,
                }));
            }
        }
    }
    Ok(None)
}

pub(super) fn hover(symbol: &str) -> Result<Option<Value>> {
    Ok(definition(symbol)?
        .map(|decl| json!({ "symbol": symbol, "kind": decl.kind, "signature": decl.detail })))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn core_index_covers_every_public_intrinsic_from_the_type_checker() {
        let files = semantic_files().unwrap();
        let indexed = files
            .iter()
            .flat_map(|file| file.decls.iter())
            .filter(|decl| decl.scope_id == 0)
            .map(|decl| decl.name.as_str())
            .collect::<BTreeSet<_>>();
        let missing = hir::runtime_intrinsic_names()
            .iter()
            .filter(|name| !name.contains(".__"))
            .filter(|name| !indexed.contains(**name))
            .collect::<Vec<_>>();
        assert!(
            missing.is_empty(),
            "public intrinsic signatures missing from the IDE: {missing:?}"
        );
    }
}
