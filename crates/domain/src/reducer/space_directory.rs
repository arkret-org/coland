use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use super::SpaceContainerProjection;

/// Derived rows follow the primary map's key order, including after replay.
/// Snapshots share the immutable index until the first write to either copy.
#[derive(Clone, Debug, Default)]
pub struct SpaceDirectory {
    rows: BTreeMap<String, SpaceContainerProjection>,
    index: OnceLock<Arc<SpaceIndex>>,
}

#[derive(Debug, Default)]
struct SpaceIndex {
    children: BTreeMap<String, Vec<String>>,
    search: Vec<(String, String)>,
}

impl std::ops::Deref for SpaceDirectory {
    type Target = BTreeMap<String, SpaceContainerProjection>;

    fn deref(&self) -> &Self::Target {
        &self.rows
    }
}

impl std::ops::DerefMut for SpaceDirectory {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.index.take();
        &mut self.rows
    }
}

impl SpaceDirectory {
    fn index(&self) -> &SpaceIndex {
        self.index.get_or_init(|| {
            let mut index = SpaceIndex::default();
            index.search.reserve(self.rows.len());
            for (id, row) in &self.rows {
                if let Some(parent) = &row.parent_ref {
                    index
                        .children
                        .entry(parent.clone())
                        .or_default()
                        .push(id.clone());
                }
                index.search.push((
                    row.container_space_id.to_lowercase(),
                    row.title.to_lowercase(),
                ));
            }
            Arc::new(index)
        })
    }

    /// Only return direct children from the same Realm as the parent.
    pub fn children(
        &self,
        parent: &SpaceContainerProjection,
    ) -> impl Iterator<Item = &SpaceContainerProjection> {
        let realm = &parent.realm_id;
        self.index()
            .children
            .get(&parent.container_space_id)
            .into_iter()
            .flatten()
            .filter_map(|id| self.rows.get(id))
            .filter(move |row| &row.realm_id == realm)
    }

    pub fn matching(&self, lowercase: &str) -> impl Iterator<Item = &SpaceContainerProjection> {
        self.rows
            .values()
            .zip(&self.index().search)
            .filter_map(move |(row, (id, title))| {
                (id.contains(lowercase) || title.contains(lowercase)).then_some(row)
            })
    }
}
