//! Deployment-local operation discovery from the mounted router, without schemas.

use std::any::TypeId;
use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

use salvo::{Handler, Router};

use crate::config::AppConfig;

pub(crate) struct ExtensionEndpoint {
    pub(crate) operation_id: &'static str,
    pub(crate) handler_type: fn() -> TypeId,
}

inventory::collect!(ExtensionEndpoint);

/// The documented endpoint and its runtime extension ID are declared together.
/// Only mounted handler types participate in discovery.
macro_rules! extension_endpoint {
    (
        [$id:literal $(, $($options:tt)*)?];
        $(#[$attr:meta])*
        $vis:vis async fn $name:ident($($params:tt)*) $(-> $result:ty)? $body:block
    ) => {
        #[cfg_attr(feature = "openapi", salvo::oapi::endpoint(operation_id = $id $(, $($options)*)?))]
        #[cfg_attr(not(feature = "openapi"), salvo::handler)]
        $(#[$attr])*
        $vis async fn $name($($params)*) $(-> $result)? $body

        inventory::submit! {
            $crate::extension_operations::ExtensionEndpoint {
                operation_id: $id,
                handler_type: std::any::TypeId::of::<$name>,
            }
        }
    };
}

pub(crate) use extension_endpoint;

fn registered_extensions(router: &Router) -> BTreeSet<&'static str> {
    fn walk(router: &Router, types: &mut Vec<TypeId>) {
        if let Some(handler) = router.goal.as_deref() {
            types.push(Handler::type_id(handler));
        }
        for child in router.routers() {
            walk(child, types);
        }
    }

    let mut goals = Vec::new();
    walk(router, &mut goals);
    let handlers: HashMap<_, _> = inventory::iter::<ExtensionEndpoint>
        .into_iter()
        .map(|entry| ((entry.handler_type)(), entry.operation_id))
        .collect();
    goals
        .into_iter()
        .filter_map(|ty| handlers.get(&ty).copied())
        .collect()
}

fn configured_extension_ids(conformance: bool) -> &'static [String] {
    static PRODUCTION: OnceLock<Vec<String>> = OnceLock::new();
    static DEVELOPMENT: OnceLock<Vec<String>> = OnceLock::new();
    let cache = if conformance {
        &DEVELOPMENT
    } else {
        &PRODUCTION
    };
    cache.get_or_init(|| {
        let router = crate::routing::application_surface_router(conformance);
        let mounted = registered_extensions(&router);
        // Raw resumable Blob transport is documented by its binding, not an
        // endpoint annotation. Keep its deployment-local IDs unchanged.
        let transport: Vec<String> =
            serde_json::from_str(include_str!("transport_operation_ids.json"))
                .expect("valid raw transport operation IDs");
        assert!(
            transport.iter().all(|id| !mounted.contains(id.as_str())),
            "raw transport registry duplicates a mounted extension endpoint"
        );
        transport
            .into_iter()
            .chain(mounted.into_iter().map(str::to_owned))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    })
}

pub(crate) fn coland_extension_operation_ids(config: &AppConfig) -> &'static [String] {
    configured_extension_ids(
        cfg!(any(test, feature = "conformance-harness")) && config.development_mode,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describe_extensions_follow_mounted_handler_types_in_both_feature_modes() {
        let production = configured_extension_ids(false);
        for id in [
            "org.arkret.coland.system.health",
            "org.arkret.coland.well_known.arkret",
            "org.arkret.coland.admin.settings.get",
            "org.arkret.coland.blob.resumable.create",
        ] {
            assert!(production.iter().any(|candidate| candidate == id), "{id}");
        }
        assert!(
            !production
                .iter()
                .any(|id| id.starts_with("org.arkret.coland.conformance."))
        );
        assert!(
            configured_extension_ids(true)
                .iter()
                .any(|id| id == "org.arkret.coland.conformance.encode")
        );
    }
}
