use crate::*;

pub fn expand_trait_defaults(module: &Module) -> Module {
    let traits = module
        .items
        .iter()
        .filter_map(|item| match item {
            ast::Item::Trait(item) => Some((item.name.clone(), item.clone())),
            _ => None,
        })
        .collect::<HashMap<_, _>>();
    let mut expanded = module.clone();
    for item in &mut expanded.items {
        let ast::Item::Impl(item) = item else {
            continue;
        };
        let Some(definition) = item.trait_name.as_ref().and_then(|name| traits.get(name)) else {
            continue;
        };
        for method in &definition.methods {
            if method.body.is_some() && !item.methods.iter().any(|found| found.name == method.name)
            {
                item.methods.push(method.as_function());
            }
        }
    }
    expanded
}

/// Check defaults against abstract Self even when no implementation uses them.
/// Required methods form signatures; concrete impl fields cannot make an invalid
/// trait body appear valid accidentally.
pub(crate) fn validate_default_bodies(module: &Module) -> Vec<String> {
    let mut errors = Vec::new();
    let declarations = index_module_declarations(module);
    for item in &module.items {
        let ast::Item::Trait(definition) = item else {
            continue;
        };
        let mut names = BTreeSet::new();
        for name in definition
            .methods
            .iter()
            .map(|item| &item.name)
            .chain(definition.associated_consts.iter().map(|item| &item.name))
        {
            if !names.insert(name) {
                errors.push(format!(
                    "trait `{}` declares duplicate member `{name}`",
                    definition.name
                ));
            }
        }
        let mut types = BTreeSet::new();
        for name in &definition.associated_types {
            if !types.insert(name) {
                errors.push(format!(
                    "trait `{}` declares duplicate associated type `{name}`",
                    definition.name
                ));
            }
        }
        errors.extend(
            crate::lower_and_capabilities::validate_generic_bounds_exist(
                &definition.name,
                &definition.generics,
                &declarations.trait_defs,
            ),
        );
        for method in &definition.methods {
            errors.extend(
                crate::lower_and_capabilities::validate_generic_bounds_exist(
                    &format!("{}.{}", definition.name, method.name),
                    &method.generics,
                    &declarations.trait_defs,
                ),
            );
            if method.body.as_ref().is_some_and(Vec::is_empty) && method.return_type != Type::Void {
                errors.push(format!(
                    "trait `{}` default body: method `{}` must return `{}`",
                    definition.name, method.name, method.return_type
                ));
            }
        }
        if !definition
            .methods
            .iter()
            .any(|method| method.body.is_some())
        {
            continue;
        }
        let mut context = module.clone();
        context
            .items
            .retain(|item| !matches!(item, ast::Item::Impl(_) | ast::Item::Test(_)));
        for item in &mut context.items {
            if let ast::Item::Function(function) = item {
                function.body.clear();
            }
        }
        context.items.push(ast::Item::Impl(ast::Impl {
            trait_name: Some(definition.name.clone()),
            generics: Vec::new(),
            for_type: Type::TypeVar("Self".to_string()),
            associated_types: definition
                .associated_types
                .iter()
                .map(|name| {
                    (
                        name.clone(),
                        Type::Named {
                            name: format!("Self::{name}"),
                            args: Vec::new(),
                        },
                    )
                })
                .collect(),
            associated_consts: definition
                .associated_consts
                .iter()
                .map(|item| ast::ConstItem {
                    name: item.name.clone(),
                    ty: item.ty.clone(),
                    value: Expr::Int(0),
                    is_pub: false,
                })
                .collect(),
            methods: definition
                .methods
                .iter()
                .map(ast::TraitMethod::as_function)
                .collect(),
            is_pub: false,
        }));
        let checked = crate::lower_and_capabilities::lower_impl(&context);
        for detail in checked
            .type_error_details
            .into_iter()
            .chain(checked.unsafe_context_violations)
            .chain(checked.trait_violations)
        {
            let detail = format!("trait `{}` default body: {detail}", definition.name);
            if !errors.contains(&detail) {
                errors.push(detail);
            }
        }
    }
    errors
}
