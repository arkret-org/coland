//! Dev-only admin collection surfaces.
//!
//! Surfaces:
//! - `GET /_coland/admin/{resource}` — paginated dev snapshot of one of the builtin admin
//!   collections (`realms`, `spaces`, `federation`, `applets`, `agents`, `reports`,
//!   `invite-tokens`, `policy`, `media`, `handles`). `realms` are security boundaries; `spaces` are
//!   authorization-transparent navigation containers.
//!
//! `actors`, `audit`, `capabilities` and `devices` have moved to the typed
//! production query endpoints (D14, see [`super::queries`]) and are no
//! longer served here.
//!
//! Authorization is enforced by the shared `RequireAdmin` middleware with
//! the SDK `admin.read` scope before this handler runs. Further hardening
//! (durable cursor pagination, redaction policy, high-risk audit signing)
//! is tracked under `_todos.md` Q9.

use std::collections::BTreeMap;

use arkret_identifiers::{DidCoreId, RealmId};
use arkret_wire::JoinRule;
use coland_contracts::admin::{
    AdminFederationOperation, AdminMediaView, AdminRealmItem, AdminSpaceView, RealmClass,
    SpaceHealth, SpaceHierarchy, SpaceHierarchyNode,
};
use coland_domain::reducer::{SpaceContainerLifecycleState, SpaceContainerProjection};
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use coland_services::events::RealmMetadata as RealmMetaRecord;
use coland_services::federation::FederationOperationQuery;
use coland_services::operation_semantics as kinds;
use salvo::extract::{JsonBody, PathParam, QueryParam};
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    AdminAuth, append_audit_log, discussion_track_for_projection_event,
    policy_document_to_response, projection_event_from_operation, strand_id_for_projection_event,
    strand_id_from_realm_id, strand_projection_for_realm,
};
use crate::state::{AppState, RealmDirectoryEntry};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub(super) struct AdminCollectionOutcome {
    resource: String,
    data: Vec<Value>,
    total: usize,
    next_cursor: Option<String>,
    production_gap: String,
}

crate::extension_operations::extension_endpoint! { ["org.arkret.coland.admin.collection", tags("coland_admin")];
#[tracing::instrument(skip_all, fields(op = "org.arkret.coland.admin.collection"))]
pub(super) async fn admin_collection(
    admin: AdminAuth,
    resource: PathParam<String>,
    limit: QueryParam<usize, false>,
    cursor: QueryParam<String, false>,
    search: QueryParam<String, false>,
    operation_id: QueryParam<String, false>,
    depot: &mut Depot,
) -> JsonResult<AdminCollectionOutcome> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = admin.session()?;
    if !state.config().development_harness_enabled() && !state.is_admin_principal(&session.actor) {
        return Err(AppError::capability_denied(
            "admin collection API requires the caller principal ID to be listed in COLAND_ADMIN_PRINCIPAL_IDS",
        ));
    }
    let resource = resource.into_inner();
    let default_limit = state.config().admin_default_page_limit;
    let max_limit = state.config().admin_max_page_limit;
    let limit = limit
        .into_inner()
        .unwrap_or(default_limit)
        .clamp(1, max_limit);
    let cursor = cursor.into_inner();

    let start = cursor
        .as_deref()
        .map(str::parse::<usize>)
        .transpose()
        .map_err(|_| AppError::param_invalid("invalid cursor"))?
        .unwrap_or_default();
    let operation_id = operation_id.into_inner();
    if operation_id.is_some() && resource != "federation" {
        return Err(AppError::param_invalid("operation_id requires the federation collection"));
    }
    let (page, total) = if resource == "federation" {
        let search = search.into_inner().unwrap_or_default();
        let query = if let Some(id) = operation_id {
            if cursor.is_some() || !search.trim().is_empty() {
                return Err(AppError::param_invalid("exact operation lookup excludes cursor and search"));
            }
            FederationOperationQuery::Exact(arkret_wire::LocalOperationId::new(id)
                .map_err(|_| AppError::param_invalid("invalid operation_id"))?)
        } else {
            FederationOperationQuery::Page {
                search: search.trim().to_owned(),
                offset: start.try_into().map_err(|_| AppError::param_invalid("invalid cursor"))?,
                limit: limit.try_into().map_err(|_| AppError::param_invalid("invalid limit"))?,
            }
        };
        admin_federation_items(state, query).await?
    } else if resource == "spaces" {
        let needle = search.into_inner().unwrap_or_default().trim().to_lowercase();
        let (rows, total) = state
            .projections()
            .read_spaces(|spaces| space_page(spaces, &needle, start, limit));
        let page = rows.into_iter().map(|mut row| {
            row.member_count = member_count(state, &row.realm_id);
            json!(row)
        }).collect::<Vec<_>>();
        (page, total)
    } else {
        let mut items = match resource.as_str() {
            "realms" => admin_realm_items(state).await,
            "applets" => admin_applet_items(state),
            "invite-tokens" => admin_invite_items(state).await.into_iter().map(|item| json!(item)).collect(),
            "policy" => admin_policy_items(state).await,
            "media" => admin_media_items(state).await,
            "handles" => super::handles::admin_handle_items(state).await.into_iter().map(|item| json!(item)).collect(),
            _ => {
                return Err(AppError::not_found("admin resource not found"));
            }
        };
        items.sort_by_key(|left| left.to_string());
        let total = items.len();
        let page = items.into_iter().skip(start).take(limit).collect();
        (page, total)
    };
    let end = start + page.len();
    let next_cursor = (end < total).then(|| end.to_string());

    append_audit_log(
        state,
        Some(&session.actor),
        "admin.collection",
        json!({
            "resource": resource.clone(),
            "device_id": session.require_human_device_id(),
            "count": page.len(),
        }),
        "accepted",
    )
    .await;

    json_ok(AdminCollectionOutcome {
        resource,
        data: page,
        total,
        next_cursor,
        production_gap: "admin_authorization_and_durable_pagination".to_owned(),
    })
}
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub(super) struct AdminCreateRealmRequestBody {
    #[serde(default)]
    title: String,
    #[serde(default)]
    topic: Option<String>,
    #[serde(default)]
    discoverability: Option<String>,
    #[serde(default, rename = "default_join_rule")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    default_join_rule: Option<JoinRule>,
    #[serde(default)]
    is_encrypted: bool,
    realm_class: String,
}

crate::extension_operations::extension_endpoint! { ["org.arkret.coland.admin.realm.create", tags("coland_admin")];
#[tracing::instrument(skip_all, fields(op = "org.arkret.coland.admin.realm.create"))]
pub(super) async fn admin_create_realm(
    admin: AdminAuth,
    body: JsonBody<AdminCreateRealmRequestBody>,
) -> JsonResult<AdminRealmItem> {
    let session = admin.session()?;
    let body = body.into_inner();
    let title = body.title.trim();
    if title.is_empty() {
        return Err(AppError::param_invalid("title is required"));
    }
    if !matches!(
        body.realm_class.as_str(),
        "principal_control" | "collaboration"
    ) {
        return Err(AppError::param_invalid(
            "realm_class must be principal_control or collaboration",
        ));
    }
    let discoverability = body
        .discoverability
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("invite_only");
    if !matches!(discoverability, "public" | "invite_only" | "private") {
        return Err(AppError::param_invalid(
            "discoverability must be public, invite_only, or private",
        ));
    }
    let _ = (discoverability, session);
    Err(AppError::unsupported_feature(
        "Realm creation requires a caller-signed canonical ak.realm.create Event",
    ))
}
}

crate::extension_operations::extension_endpoint! { ["org.arkret.coland.admin.realm.get", tags("coland_admin")];
#[tracing::instrument(skip_all, fields(op = "org.arkret.coland.admin.realm.get"))]
pub(super) async fn admin_get_realm(
    realm_id: PathParam<String>,
    depot: &mut Depot,
) -> JsonResult<AdminRealmItem> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let realm_id = realm_id.into_inner();
    json_ok(admin_get_realm_item(state, &realm_id).await?)
}
}

async fn admin_realm_items(state: &AppState) -> Vec<Value> {
    let meta: BTreeMap<String, _> = state
        .realms()
        .realm_metadata_list()
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
    // Snapshot the Realm registry under lock, then drop it: downstream
    // helpers (`strand_projection_for_realm` → plaintext-service policy)
    // reach back into `state.realms`, and `Mutex` is non-reentrant — holding
    // the guard across the map closure deadlocks on the second resource pass.
    let realm_snapshot: Vec<RealmDirectoryEntry> = {
        let realms = state.realm_directory().snapshot();
        realms
            .search(Default::default())
            .into_iter()
            .cloned()
            .collect()
    };
    let mut items = Vec::new();
    for realm in realm_snapshot {
        let realm_id = realm.realm_id.as_str().to_owned();
        items.push(json!(
            admin_realm_item_value(state, realm, meta.get(&realm_id).cloned()).await
        ));
    }
    items
}

pub(super) async fn admin_get_realm_item(
    state: &AppState,
    realm_id: &str,
) -> Result<AdminRealmItem, AppError> {
    let realm_id_value = RealmId::new(realm_id.to_owned())
        .map_err(|error| AppError::param_invalid(format!("invalid realm_id: {error}")))?;
    let realm = {
        let realms = state.realm_directory().snapshot();
        realms.get(&realm_id_value).cloned()
    }
    .ok_or_else(|| AppError::not_found("realm not found"))?;
    let realm_meta = state
        .realms()
        .realm_metadata(realm_id)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?;
    Ok(admin_realm_item_value(state, realm, realm_meta).await)
}

async fn admin_realm_item_value(
    state: &AppState,
    realm: RealmDirectoryEntry,
    realm_meta: Option<RealmMetaRecord>,
) -> AdminRealmItem {
    let realm_id = realm.realm_id.as_str().to_owned();
    let strand =
        strand_projection_for_realm(state, &realm_id, &realm.title, realm.description.as_deref())
            .await
            .expect("RealmDirectoryEntry contains a validated canonical RealmId");
    AdminRealmItem {
        kind: "realm".to_owned(),
        id: realm_id.clone(),
        strand,
        strand_id: strand_id_from_realm_id(&realm_id)
            .expect("RealmDirectoryEntry contains a validated canonical RealmId"),
        realm_id,
        title: realm.title,
        topic: realm.description,
        category: realm.category,
        // Both classifiers are closed registry values held as free-form
        // strings by the directory entry / metadata record. An unrecognised
        // stored value projects as `None` — emitting it raw would make the
        // whole admin page unparsable for every consumer of this contract.
        realm_class: realm.realm_class.as_deref().and_then(RealmClass::from_wire),
        discoverability: realm_meta.as_ref().and_then(|meta| {
            serde_json::from_value(Value::String(meta.discoverability.clone())).ok()
        }),
        default_join_rule: realm
            .default_join_rule
            .and_then(|value| serde_json::from_value(Value::String(value)).ok()),
        tags: realm.tags.into_iter().collect(),
        public: realm.public,
        member_count: realm.members.len(),
        members: realm.members.iter().map(ToString::to_string).collect(),
        created_by: realm_meta.as_ref().and_then(|meta| {
            serde_json::from_str::<arkret_wire::ActorId>(&meta.owner)
                .ok()?
                .signing_principal_id()
                .cloned()
        }),
        history_access: realm_meta.as_ref().map(|meta| meta.history_access.clone()),
        is_encrypted: realm_meta
            .as_ref()
            .and_then(|meta| meta.encryption_profile.as_deref())
            .is_some_and(|profile| profile != "plaintext"),
        is_blocked: realm_meta.as_ref().is_some_and(|meta| meta.deleted),
        plaintext_visible_services: realm_meta
            .as_ref()
            .map(|meta| {
                meta.plaintext_visible_services
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default(),
        deleted: realm_meta.as_ref().is_some_and(|meta| meta.deleted),
        created_at: realm_meta.as_ref().map(|meta| meta.created_at),
        updated_at: realm_meta.as_ref().map(|meta| meta.updated_at),
    }
}

fn member_count(state: &AppState, realm_id: &str) -> usize {
    RealmId::new(realm_id.to_owned()).map_or(0, |id| state.realm_directory().member_count(&id))
}

type Spaces = coland_domain::reducer::SpaceDirectory;

fn space_page(
    spaces: &Spaces,
    needle: &str,
    start: usize,
    limit: usize,
) -> (Vec<AdminSpaceView>, usize) {
    let project = |row: &SpaceContainerProjection| AdminSpaceView {
        id: row.container_space_id.clone(),
        name: row.title.clone(),
        realm_id: row.realm_id.clone(),
        kind: row.kind.clone(),
        health: space_health(row.state),
        created_at: row.created_at,
        parent_space_id: row.parent_ref.clone(),
        member_count: 0,
    };
    if needle.is_empty() {
        return (
            spaces
                .values()
                .skip(start)
                .take(limit)
                .map(project)
                .collect(),
            spaces.len(),
        );
    }
    let mut total = 0;
    let mut rows = Vec::new();
    for row in spaces.matching(needle) {
        if total >= start && rows.len() < limit {
            rows.push(project(row));
        }
        total += 1;
    }
    (rows, total)
}

fn hierarchy(spaces: &Spaces, id: &str) -> Option<SpaceHierarchy> {
    let center = spaces.get(id)?;
    let node = |row: &SpaceContainerProjection| SpaceHierarchyNode {
        space_id: row.container_space_id.clone(),
        name: row.title.clone(),
        member_count: 0,
    };
    Some(SpaceHierarchy {
        space_id: id.to_owned(),
        name: center.title.clone(),
        parent: center
            .parent_ref
            .as_ref()
            .and_then(|parent| spaces.get(parent))
            .filter(|p| p.realm_id == center.realm_id)
            .map(node),
        children: spaces.children(center).map(node).collect(),
    })
}

crate::extension_operations::extension_endpoint! { ["org.arkret.coland.admin.space.get", tags("coland_admin")];
#[tracing::instrument(skip_all, fields(op = "org.arkret.coland.admin.space.get"))]
pub(super) async fn admin_get_space(
    admin: AdminAuth,
    space_id: PathParam<String>,
    depot: &mut Depot,
) -> JsonResult<SpaceHierarchy> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = admin.session()?;
    if !state.config().development_harness_enabled() && !state.is_admin_principal(&session.actor) {
        return Err(AppError::capability_denied("admin principal required"));
    }
    let id = space_id.into_inner();
    let (mut tree, realm_id) = state.projections().read_spaces(|spaces| {
        Some((hierarchy(spaces, &id)?, spaces.get(&id)?.realm_id.clone()))
    }).ok_or_else(|| AppError::not_found("space not found"))?;
    let members = member_count(state, &realm_id);
    for node in tree.parent.iter_mut().chain(&mut tree.children) {
        node.member_count = members;
    }
    append_audit_log(
        state,
        Some(&session.actor),
        "admin.space.get",
        json!({"space_id": id, "device_id": session.require_human_device_id()}),
        "accepted",
    ).await;
    json_ok(tree)
}
}

/// Project the reducer lifecycle onto the admin contract's closed set. The
/// match is exhaustive on purpose: a new reducer state must be classified
/// here rather than degrade to a default badge in the console.
fn space_health(state: SpaceContainerLifecycleState) -> SpaceHealth {
    match state {
        SpaceContainerLifecycleState::Active => SpaceHealth::Active,
        SpaceContainerLifecycleState::Archived => SpaceHealth::Archived,
        SpaceContainerLifecycleState::Tombstoned => SpaceHealth::Tombstoned,
    }
}

async fn admin_federation_items(
    state: &AppState,
    query: FederationOperationQuery,
) -> Result<(Vec<Value>, usize), AppError> {
    let (operations, total) =
        state
            .federation()
            .query_operations(query)
            .await
            .map_err(|error| {
                tracing::error!(%error, "federation operation lookup failed");
                AppError::internal("federation operation lookup failed")
            })?;
    let page = operations
        .into_iter()
        .map(|operation| {
            let realm_id = operation
                .require_realm_id()
                .map_err(|_| AppError::internal("invalid federation operation scope"))?;
            let projected = projection_event_from_operation(&operation, None, &realm_id);
            let strand_id = strand_id_for_projection_event(&projected);
            let track = discussion_track_for_projection_event(&projected, strand_id.as_deref())
                .and_then(|value| value.as_str().map(ToOwned::to_owned));
            let canonical_kind = kinds::canonical_kind(&operation);
            let digest = operation.operation_digest().ok();
            Ok(json!(AdminFederationOperation {
                kind: "federation_operation".to_owned(),
                operation_id: operation.operation_id,
                realm_id,
                operation_kind: operation.operation_kind,
                canonical_kind,
                strand_id,
                track,
                digest,
                created_at: operation.created_at,
            }))
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    Ok((page, total))
}

/// Snapshot of the in-memory applet registry maintained
/// by `reducer::ProjectionState::applets`. Each row is one applet
/// identified by canonical `applet_id`, with the latest registration metadata.
/// Entries appear after an accepted `ak.applet.registration`.
fn admin_applet_items(state: &AppState) -> Vec<Value> {
    let applets = state.projections().read(|proj| proj.applets.clone());
    applets
        .values()
        .map(|applet| {
            json!({
                "applet_id": applet.applet_id,
                "service_id": applet.service_id,
                "capabilities": applet.capabilities,
                "claimed_profiles": applet.claimed_profiles,
                "registration_epoch": applet.registration_epoch,
                "registered_at": arkret_canonical::format_timestamp_canonical(
                    applet.registered_at
                ),
                "updated_at": arkret_canonical::format_timestamp_canonical(
                    applet.updated_at
                ),
            })
        })
        .collect()
}

pub(super) async fn admin_invite_items(
    state: &AppState,
) -> Vec<coland_contracts::admin::invite_tokens::AdminInviteTokenItem> {
    state
        .invite_requests()
        .invites_in_realm(None)
        .await
        .unwrap_or_default()
        .iter()
        .filter_map(admin_invite_item)
        .collect()
}

pub(super) fn admin_invite_item(
    invite: &coland_storage::InviteCurrent,
) -> Option<coland_contracts::admin::invite_tokens::AdminInviteTokenItem> {
    let inviter = invite.inviter.signing_principal_id()?.clone();
    let invitee = Some(invite.invitee_account_id.principal_id.clone());
    Some(
        coland_contracts::admin::invite_tokens::AdminInviteTokenItem {
            kind: "directed_invite".to_owned(),
            id: invite.invite_id.to_string(),
            invite_id: invite.invite_id.to_string(),
            realm_id: invite.realm_id.to_string(),
            inviter_id: inviter.clone(),
            created_by: inviter,
            invitee_id: invitee,
            introduction_evidence_digest: Some(invite.introduction_evidence_digest.to_string()),
            status: invite.state.as_str().to_owned(),
            uses_allowed: 1,
            uses_completed: u64::from(invite.state == arkret_wire::InviteState::Accepted),
            uses_pending: u64::from(invite.state == arkret_wire::InviteState::Pending),
            expires_at: Some(invite.expires_at),
            created_at: invite.created_at,
        },
    )
}

async fn admin_policy_items(state: &AppState) -> Vec<Value> {
    state
        .governance()
        .policy_documents()
        .await
        .unwrap_or_default()
        .iter()
        .filter_map(|policy| policy_document_to_response(policy).ok())
        .map(|policy| json!(policy))
        .collect()
}

pub(super) async fn admin_media_items(state: &AppState) -> Vec<Value> {
    state
        .deliveries()
        .blobs()
        .await
        .unwrap_or_default()
        .iter()
        .map(|blob| {
            json!(AdminMediaView {
                kind: "media".to_owned(),
                sha256: blob.sha256.clone(),
                media_type: blob.media_type.clone(),
                filename: blob.filename.clone(),
                realm_id: blob.realm_id().map(str::to_owned),
                encrypted: blob.encryption.is_some(),
                uploaded_by: DidCoreId::new(blob.uploaded_by.clone())
                    .expect("BlobRecord uploaded_by must be a validated DID core id"),
                // The blob store keeps the byte count signed; the wire
                // contract does not, so a corrupt negative row reports 0
                // rather than wrapping to 18 exabytes.
                size_bytes: blob.size_bytes.max(0) as u64,
                created_at: blob.created_at,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_collection_serializes_one_page_only() {
        let outcome = AdminCollectionOutcome {
            resource: "spaces".into(),
            data: vec![json!({"id": "space"})],
            total: 2,
            next_cursor: Some("1".into()),
            production_gap: "admin_authorization_and_durable_pagination".into(),
        };
        let value = json!(outcome);
        assert_eq!(value["data"][0]["id"], "space");
        assert!(value.get("items").is_none());
        assert!(value.get("spaces").is_none());
    }

    #[test]
    fn space_search_precedes_paging_and_hierarchy_stops_at_direct_neighbors() {
        let mut spaces = Spaces::default();
        for (id, parent, title) in [
            ("a", None, "Parent"),
            ("b", Some("a"), "Team"),
            ("c", Some("b"), "Team child"),
            ("d", Some("c"), "Other"),
        ] {
            spaces.insert(
                id.to_owned(),
                SpaceContainerProjection {
                    container_space_id: id.into(),
                    title: title.into(),
                    realm_id: "home".into(),
                    kind: "list".into(),
                    parent_ref: parent.map(str::to_owned),
                    state: SpaceContainerLifecycleState::Active,
                    fields: Default::default(),
                    rank: None,
                    state_changed_at: None,
                    created_by: String::new(),
                    created_at: None,
                    updated_by: None,
                    updated_at: None,
                    orphaned: false,
                },
            );
        }
        let (rows, count) = space_page(&spaces, "team", 1, 1);
        assert_eq!(count, 2);
        assert_eq!(rows[0].id, "c");
        let tree = hierarchy(&spaces, "b").expect("known center");
        assert_eq!(tree.parent.expect("parent").space_id, "a");
        assert_eq!(tree.children.len(), 1);
        assert_eq!(tree.children[0].space_id, "c");
        assert!(hierarchy(&spaces, "absent").is_none());
        let old = spaces.clone();
        let child = spaces.get_mut("c").unwrap();
        child.title = "Moved".into();
        child.parent_ref = Some("a".into());
        assert_eq!(space_page(&spaces, "team", 0, 9).1, 1);
        assert_eq!(space_page(&old, "team", 0, 9).1, 2);
        assert!(hierarchy(&spaces, "b").unwrap().children.is_empty());
        spaces.get_mut("c").unwrap().realm_id = "other".into();
        assert_eq!(hierarchy(&spaces, "a").unwrap().children.len(), 1);
        assert!(hierarchy(&spaces, "c").unwrap().parent.is_none());
    }
}
