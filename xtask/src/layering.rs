use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

const GUARDED_PACKAGES: &[&str] = &[
    "coland",
    "coland-http",
    "coland-services",
    "coland-storage-postgres",
    "coland-storage",
    "coland-domain",
    "coland-contracts",
    "coland-test-support",
    "coland-keystore-keygen",
    "xtask",
];

// These edges only link a test target to its adapter or test harness.
// They must not become a production or build-script dependency.
const TEST_EDGES: &[(&str, &[&str])] = &[
    (
        "coland",
        &["coland-contracts", "coland-domain", "coland-test-support"],
    ),
    (
        "coland-http",
        &[
            "coland-storage-postgres",
            "coland-test-support",
            "diesel",
            "diesel-async",
        ],
    ),
    (
        "coland-services",
        &["coland-storage-postgres", "diesel", "diesel-async"],
    ),
    (
        "coland-storage-postgres",
        &[
            "coland-storage-postgres",
            "coland-test-support",
            "coland-http",
            "coland-services",
        ],
    ),
];

const ALLOWED: &[(&str, &str)] = &[
    ("coland-test-support", "coland-domain"),
    ("coland-test-support", "coland-http"),
    ("coland-test-support", "coland-services"),
    ("coland-test-support", "coland-storage"),
    ("coland-test-support", "coland-storage-postgres"),
    ("coland", "coland-http"),
    ("coland", "coland-services"),
    ("coland", "coland-storage"),
    ("coland", "coland-storage-postgres"),
    ("coland-http", "coland-domain"),
    ("coland-http", "coland-services"),
    ("coland-http", "coland-storage"),
    ("coland-http", "coland-contracts"),
    ("coland-http", "arkret-sdk"),
    ("coland-services", "coland-domain"),
    ("coland-services", "coland-storage"),
    ("coland-services", "arkret-sdk"),
    ("coland-storage-postgres", "coland-storage"),
    ("coland-storage-postgres", "coland-domain"),
    ("coland-storage", "coland-domain"),
    ("coland-storage", "coland-contracts"),
    ("coland-storage", "arkret-sdk"),
    ("coland-domain", "arkret-sdk"),
    ("coland-contracts", "arkret-sdk"),
];

const BANNED: &[(&str, &[&str])] = &[
    (
        "coland-domain",
        &[
            "salvo",
            "diesel",
            "diesel-async",
            "tokio",
            "reqwest",
            "object_store",
        ],
    ),
    (
        "coland-storage",
        &[
            "salvo",
            "diesel",
            "diesel-async",
            "tokio-postgres",
            "postgres",
            "sqlx",
            "deadpool",
            "object_store",
            "rusqlite",
        ],
    ),
    (
        "coland-services",
        &[
            "salvo",
            "diesel",
            "diesel-async",
            "object_store",
            "deadpool",
        ],
    ),
    (
        "coland-http",
        &["diesel", "diesel-async", "tokio-postgres", "object_store"],
    ),
];

pub fn check() {
    let output = Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--locked",
            "--all-features",
            "--format-version",
            "1",
        ])
        .output()
        .expect("failed to run cargo metadata");
    if !output.status.success() {
        eprintln!(
            "cargo metadata failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::process::exit(1);
    }

    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cargo metadata returned invalid JSON");
    let packages = metadata["packages"]
        .as_array()
        .expect("cargo metadata did not contain packages");
    let workspace_names = packages
        .iter()
        .filter_map(|package| package["name"].as_str())
        .collect::<BTreeSet<_>>();
    let guarded = GUARDED_PACKAGES.iter().copied().collect::<BTreeSet<_>>();
    let allowed = ALLOWED.iter().copied().collect::<BTreeSet<_>>();
    let mut graph = BTreeMap::<String, BTreeSet<String>>::new();
    let mut errors = Vec::new();

    for package in packages {
        let name = package["name"]
            .as_str()
            .expect("package name must be a string");
        // Full metadata includes direct and transitive test/build dependencies.
        // Product runtimes belong in the joint suite, outside this workspace.
        if name == "savfox" || name.starts_with("savfox-") {
            errors.push(format!(
                "external Agent runtime in Coland dependency graph: {name}"
            ));
        }
        if !guarded.contains(name) {
            continue;
        }
        let manifest = std::path::Path::new(package["manifest_path"].as_str().unwrap());
        let root = manifest.parent().unwrap().canonicalize().unwrap();
        for tree in ["src", "tests", "examples", "benches", "build.rs"] {
            let path = root.join(tree);
            if path.exists() {
                check_sources(&root, &path, &mut errors);
            }
        }
        graph.entry(name.to_owned()).or_default();
        let dependencies = package["dependencies"]
            .as_array()
            .expect("package dependencies must be an array");
        for dependency in dependencies {
            let dependency_package = dependency["name"]
                .as_str()
                .expect("dependency package name");
            let test = dependency["kind"].as_str() == Some("dev");
            if test
                && TEST_EDGES
                    .iter()
                    .any(|(from, edges)| *from == name && edges.contains(&dependency_package))
            {
                continue;
            }
            if workspace_names.contains(dependency_package) && guarded.contains(dependency_package)
            {
                graph
                    .entry(name.to_owned())
                    .or_default()
                    .insert(dependency_package.to_owned());
                if !allowed.contains(&(name, dependency_package)) {
                    errors.push(format!(
                        "illegal workspace dependency: {name} -> {dependency_package}"
                    ));
                }
            }
            if BANNED
                .iter()
                .find(|(package_name, _)| *package_name == name)
                .is_some_and(|(_, banned)| banned.contains(&dependency_package))
            {
                errors.push(format!("banned dependency: {name} -> {dependency_package}"));
            }
        }
    }

    let mut visited = BTreeSet::new();
    let mut active = BTreeSet::new();
    let mut path = Vec::new();
    for node in graph.keys() {
        detect_cycle(
            node,
            &graph,
            &mut visited,
            &mut active,
            &mut path,
            &mut errors,
        );
    }

    if errors.is_empty() {
        println!("layering check passed");
    } else {
        for error in errors {
            eprintln!("{error}");
        }
        std::process::exit(1);
    }
}

fn detect_cycle(
    node: &str,
    graph: &BTreeMap<String, BTreeSet<String>>,
    visited: &mut BTreeSet<String>,
    active: &mut BTreeSet<String>,
    path: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    if visited.contains(node) {
        return;
    }
    if !active.insert(node.to_owned()) {
        if let Some(start) = path.iter().position(|entry| entry == node) {
            let mut cycle = path[start..].to_vec();
            cycle.push(node.to_owned());
            errors.push(format!(
                "workspace dependency cycle: {}",
                cycle.join(" -> ")
            ));
        }
        return;
    }

    path.push(node.to_owned());
    if let Some(edges) = graph.get(node) {
        for next in edges {
            detect_cycle(next, graph, visited, active, path, errors);
        }
    }
    path.pop();
    active.remove(node);
    visited.insert(node.to_owned());
}

fn check_sources(root: &std::path::Path, path: &std::path::Path, errors: &mut Vec<String>) {
    if path.is_dir() {
        for entry in std::fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            if !entry.file_type().unwrap().is_symlink() {
                check_sources(root, &entry.path(), errors);
            }
        }
        return;
    }
    if !path.extension().is_some_and(|ext| ext == "rs") {
        return;
    }
    let source = std::fs::read_to_string(path).unwrap();
    if root.ends_with("crates/services") && path.starts_with(root.join("src")) {
        match syn::parse_file(&source) {
            Ok(file) => {
                for marker in exposed_transport_markers(&file.items) {
                    errors.push(format!(
                        "{} exposes transport marker {marker}",
                        path.display()
                    ));
                }
            }
            Err(error) => errors.push(format!("{}: {error}", path.display())),
        }
    }
    for (line, raw) in source.lines().enumerate() {
        let declaration = raw.trim_start();
        if !(declaration.starts_with("#[path") || declaration.starts_with("include!(")) {
            continue;
        }
        let Some(relative) = declaration.split('"').nth(1) else {
            continue;
        };
        let target = path.parent().unwrap().join(relative);
        if target
            .canonicalize()
            .is_ok_and(|file| !file.starts_with(root))
        {
            errors.push(format!(
                "source crosses package boundary at {}:{}: {relative}",
                path.display(),
                line + 1
            ));
        }
    }
}

// The package graph rejects adapter dependencies. Inspect public declarations
// separately so internal durable cursors may still use private serde codecs.
fn exposed_transport_markers(items: &[syn::Item]) -> BTreeSet<String> {
    use syn::Item;
    use syn::Visibility::Public;
    use syn::punctuated::Punctuated;
    use syn::visit::Visit;

    #[derive(Default)]
    struct Surface(BTreeSet<String>);
    impl<'ast> Visit<'ast> for Surface {
        fn visit_path(&mut self, path: &'ast syn::Path) {
            for segment in &path.segments {
                let name = segment.ident.to_string();
                if matches!(
                    name.as_str(),
                    "salvo"
                        | "salvo_oapi"
                        | "Extractible"
                        | "ToSchema"
                        | "Serialize"
                        | "Deserialize"
                ) {
                    self.0.insert(name);
                }
            }
            syn::visit::visit_path(self, path);
        }

        fn visit_meta_list(&mut self, list: &'ast syn::MetaList) {
            if (list.path.is_ident("derive") || list.path.is_ident("cfg_attr"))
                && let Ok(items) =
                    list.parse_args_with(Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated)
            {
                for item in &items {
                    self.visit_meta(item);
                }
            }
        }

        fn visit_field(&mut self, field: &'ast syn::Field) {
            if matches!(field.vis, Public(_)) {
                self.visit_type(&field.ty);
            }
        }

        fn visit_variant(&mut self, variant: &'ast syn::Variant) {
            for field in &variant.fields {
                self.visit_type(&field.ty);
            }
        }

        fn visit_block(&mut self, _: &'ast syn::Block) {}
    }

    let mut surface = Surface::default();
    for item in items {
        match item {
            Item::Mod(module) => {
                if let Some((_, nested)) = &module.content {
                    surface.0.extend(exposed_transport_markers(nested));
                }
            }
            Item::Struct(v) if matches!(v.vis, Public(_)) => surface.visit_item_struct(v),
            Item::Enum(v) if matches!(v.vis, Public(_)) => surface.visit_item_enum(v),
            Item::Type(v) if matches!(v.vis, Public(_)) => surface.visit_item_type(v),
            Item::Fn(v) if matches!(v.vis, Public(_)) => surface.visit_signature(&v.sig),
            Item::Trait(v) if matches!(v.vis, Public(_)) => surface.visit_item_trait(v),
            Item::Impl(v) => {
                for method in &v.items {
                    if let syn::ImplItem::Fn(f) = method
                        && matches!(f.vis, Public(_))
                    {
                        surface.visit_signature(&f.sig);
                    }
                }
            }
            _ => {}
        }
    }
    surface.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_boundary_inspects_public_declarations_and_ignores_comments_and_private_payloads() {
        let file = syn::parse_file(
            r#"
            // salvo::ToSchema Serialize Deserialize
            #[derive(serde::Serialize)]
            struct Cursor;
            pub fn load() { let _ = "Extractible"; }
        "#,
        )
        .unwrap();
        assert!(exposed_transport_markers(&file.items).is_empty());
        let file = syn::parse_file(
            r#"
            pub mod added {
                #[derive(serde::Serialize)]
                #[cfg_attr(feature = "openapi", derive(ToSchema))]
                pub struct Output;
                pub fn read(req: &salvo::Request) {}
                pub trait Port { fn load<T: serde::Deserialize<'static>>(&self); }
            }
        "#,
        )
        .unwrap();
        assert_eq!(
            exposed_transport_markers(&file.items),
            BTreeSet::from(["Serialize", "ToSchema", "salvo", "Deserialize"].map(String::from))
        );
    }
}
