use super::*;

#[test]
fn trait_methods_support_inheritance_generic_signatures_and_family_rename() {
    let text = "trait Contract {\n    fn change(self: Self, value: i32) -> i32;\n    fn doubled(self: Self) -> i32 { return Self.change(self, 2) }\n    fn identity<T>(value: T) -> T { return value }\n}\nstruct First { value: i32 }\nimpl Contract for First {\n    fn change(self: Self, value: i32) -> i32 { return value }\n}\nstruct Second { value: i32 }\nimpl Contract for Second {\n    fn change(self: Self, value: i32) -> i32 { return value }\n}\nfn main() -> i32 {\n    let a = First.change(First { value: 1 }, 2)\n    let b = Second.change(Second { value: 1 }, 2)\n    return First.identity<i32>(a + b)\n}\n";
    let path = std::env::temp_dir().join(format!("fzy-trait-lsp-{}.fzy", std::process::id()));
    let uri = path_to_uri(&path);
    let mut ws = WorkspaceState::default();
    ws.docs.insert(
        uri.clone(),
        Document {
            path,
            version: 1,
            text: text.to_string(),
        },
    );
    let row = text.lines().nth(16).unwrap();
    let params = json!({"textDocument": {"uri": uri}, "position": {"line": 16, "character": row.find("identity").unwrap() + 2}});
    let hover = lsp_hover_at_position(&ws, &params).unwrap();
    assert!(
        hover["contents"]["value"]
            .as_str()
            .unwrap()
            .contains("First.identity<T>"),
        "{hover}"
    );
    let definition = lsp_definition_at_position(&ws, &params).unwrap();
    assert_eq!(definition[0]["range"]["start"]["line"], 3);
    let signature = lsp_signature_help(&ws, &json!({"textDocument": {"uri": uri}, "position": {"line": 16, "character": row.find("(a").unwrap() + 2}})).unwrap();
    assert!(
        signature["signatures"][0]["label"]
            .as_str()
            .unwrap()
            .contains("First.identity<T>(value: T)"),
        "{signature}"
    );
    let semantics = workspace_semantics(&ws, Some(&uri)).unwrap();
    let own = semantics
        .files
        .iter()
        .find(|file| file.path == uri_to_path(&uri).unwrap())
        .unwrap();
    let inherited = own
        .decls
        .iter()
        .find(|decl| decl.name == "First.doubled")
        .unwrap();
    assert!(inherited.detail.contains("self: First"));
    let conflict = lsp_rename(
        &ws,
        &json!({"textDocument": {"uri": uri}, "position": {"line": 14, "character": text.lines().nth(14).unwrap().find("change").unwrap() + 1}, "newName": "identity"}),
    );
    assert!(conflict.is_err());
    let rename = lsp_rename(&ws, &json!({"textDocument": {"uri": uri}, "position": {"line": 14, "character": text.lines().nth(14).unwrap().find("change").unwrap() + 1}, "newName": "update"})).unwrap();
    let mut edits = rename["changes"][&uri].as_array().unwrap().clone();
    assert_eq!(edits.len(), 6, "{rename}");
    edits.sort_by_key(|edit| {
        (
            edit["range"]["start"]["line"].as_u64().unwrap(),
            edit["range"]["start"]["character"].as_u64().unwrap(),
        )
    });
    let mut rows = text.lines().map(str::to_string).collect::<Vec<_>>();
    for edit in edits.into_iter().rev() {
        let line = edit["range"]["start"]["line"].as_u64().unwrap() as usize;
        let start = edit["range"]["start"]["character"].as_u64().unwrap() as usize;
        let end = edit["range"]["end"]["character"].as_u64().unwrap() as usize;
        rows[line].replace_range(start..end, edit["newText"].as_str().unwrap());
    }
    let renamed = rows.join("\n");
    for expected in [
        "Self.update(self",
        "First.update(First",
        "Second.update(Second",
    ] {
        assert!(renamed.contains(expected), "{renamed}");
    }
    let module = parser::parse(&renamed, "renamed").unwrap();
    let typed = hir::lower(&module);
    assert_eq!(typed.type_errors, 0, "{:?}", typed.type_error_details);
    assert!(
        typed.trait_violations.is_empty(),
        "{:?}",
        typed.trait_violations
    );
    let partial = format!("{text}\nfn choose() -> i32 {{\n    return First.");
    ws.docs.get_mut(&uri).unwrap().text = partial.clone();
    ws.docs.get_mut(&uri).unwrap().version += 1;
    let completion = lsp_completion(&ws, &json!({"textDocument": {"uri": uri}, "position": {"line": partial.lines().count()-1, "character": partial.lines().last().unwrap().len()}})).unwrap();
    let items = completion["items"].as_array().unwrap();
    for name in ["identity", "change", "doubled"] {
        assert!(
            items.iter().any(|item| item["label"] == name),
            "{completion}"
        );
    }
}

#[test]
fn trait_methods_support_cli_lookup_and_on_disk_rename() {
    let path = std::env::temp_dir().join(format!(
        "fzy-trait-cli-{}.fzy",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&path, "trait Contract {\nfn get() -> i32 { return 7 }\n}\nstruct Value { count: i32 }\nimpl Contract for Value {}\nfn main() -> i32 { return Value.get() }\n").unwrap();
    let hover = hover_for_symbol(&path, "Value.get").unwrap();
    assert!(hover["signature"].as_str().unwrap().contains("Value.get"));
    let definition = definition_for_symbol(&path, "Value.get").unwrap();
    assert_eq!(definition.line, 2);
    let renamed = super::super::rename_on_disk(&path, "Value.get", "answer").unwrap();
    assert_eq!(renamed.replacements, 2);
    let source = std::fs::read_to_string(&path).unwrap();
    assert!(source.contains("fn answer()"));
    assert!(source.contains("Value.answer()"));
    let checked = verify_file(&path).unwrap();
    assert!(
        !checked
            .diagnostic_details
            .iter()
            .any(|item| matches!(item.severity, diagnostics::Severity::Error)),
        "{checked:?}"
    );
    std::fs::remove_file(path).unwrap();
}
