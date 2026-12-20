//! Object storage abstraction for user-uploaded bytes.
//!
//! Database rows store object metadata and an object key. The bytes live
//! behind this trait so deployments can choose local disk or an S3-compatible
//! object store without changing HTTP handlers or persistence code.

use std::ops::Range;
use std::path::Path as FsPath;
use std::sync::Arc;

use bytes::Bytes;
use coland_http::config::ObjectStorageConfig;
use coland_services::delivery::{ObjectAccessError, ObjectStoragePort};
use futures_util::stream::BoxStream;
use futures_util::{StreamExt as _, TryStreamExt as _};
use object_store::aws::AmazonS3Builder;
use object_store::local::LocalFileSystem;
use object_store::path::Path as ObjectPath;
use object_store::{GetOptions, ObjectStore, ObjectStoreExt};
use tokio::io::AsyncReadExt as _;

fn storage_failure(error: object_store::Error) -> ObjectAccessError {
    match error {
        object_store::Error::NotFound { .. } => ObjectAccessError::NotFound,
        _ => ObjectAccessError::Unavailable,
    }
}

async fn next_part(
    file: &mut tokio::fs::File,
    remaining: &mut u64,
) -> Result<Bytes, ObjectAccessError> {
    let n = (*remaining).min(MULTIPART_UPLOAD_CHUNK_BYTES as u64) as usize;
    let mut bytes = vec![0; n];
    file.read_exact(&mut bytes)
        .await
        .map_err(|_| ObjectAccessError::Unavailable)?;
    *remaining -= n as u64;
    if *remaining == 0
        && file
            .read(&mut [0])
            .await
            .map_err(|_| ObjectAccessError::Unavailable)?
            != 0
    {
        return Err(ObjectAccessError::Corrupt);
    }
    Ok(bytes.into())
}

pub fn build_object_storage(
    config: &ObjectStorageConfig,
) -> anyhow::Result<Arc<dyn ObjectStoragePort>> {
    match config {
        ObjectStorageConfig::Local { root, prefix } => {
            std::fs::create_dir_all(root)?;
            let store = LocalFileSystem::new_with_prefix(root)?.with_fsync(true);
            Ok(Arc::new(ObjectStoreStorage {
                backend_name: "filesystem",
                prefix: prefix.clone(),
                store: Arc::new(store),
            }))
        }
        ObjectStorageConfig::S3Compatible {
            bucket,
            region,
            endpoint,
            access_key_id,
            secret_access_key,
            session_token,
            prefix,
            force_path_style,
            allow_http,
            skip_signature,
        } => {
            let mut builder = AmazonS3Builder::new()
                .with_bucket_name(bucket)
                .with_region(region)
                .with_virtual_hosted_style_request(!force_path_style)
                .with_allow_http(*allow_http)
                .with_skip_signature(*skip_signature);
            if let Some(endpoint) = endpoint {
                builder = builder.with_endpoint(endpoint);
            }
            if let (Some(access_key_id), Some(secret_access_key)) =
                (access_key_id, secret_access_key)
            {
                builder = builder
                    .with_access_key_id(access_key_id)
                    .with_secret_access_key(secret_access_key);
            }
            if let Some(session_token) = session_token {
                builder = builder.with_token(session_token);
            }
            Ok(Arc::new(ObjectStoreStorage {
                backend_name: "s3",
                prefix: prefix.clone(),
                store: Arc::new(builder.build()?),
            }))
        }
    }
}

struct ObjectStoreStorage {
    backend_name: &'static str,
    prefix: String,
    store: Arc<dyn ObjectStore>,
}

const MULTIPART_UPLOAD_CHUNK_BYTES: usize = 8 * 1024 * 1024;

#[async_trait::async_trait]
impl ObjectStoragePort for ObjectStoreStorage {
    fn backend_name(&self) -> String {
        self.backend_name.to_owned()
    }

    fn object_key_for_sha256(&self, sha256: &str) -> String {
        let key = format!("sha256/{sha256}");
        if self.prefix.is_empty() {
            key
        } else {
            format!("{}/{key}", self.prefix)
        }
    }

    async fn put(&self, key: &str, bytes: Bytes) -> Result<(), ObjectAccessError> {
        self.store
            .put(&object_path(key)?, bytes.into())
            .await
            .map_err(storage_failure)?;
        Ok(())
    }

    async fn put_file(&self, key: &str, file_path: &FsPath) -> Result<(), ObjectAccessError> {
        let path = object_path(key)?;
        let mut file = tokio::fs::File::open(file_path)
            .await
            .map_err(|_| ObjectAccessError::Unavailable)?;
        let mut remaining = file
            .metadata()
            .await
            .map_err(|_| ObjectAccessError::Unavailable)?
            .len();
        if remaining <= MULTIPART_UPLOAD_CHUNK_BYTES as u64 {
            return self
                .put(key, next_part(&mut file, &mut remaining).await?)
                .await;
        }
        let mut upload = self
            .store
            .put_multipart(&path)
            .await
            .map_err(storage_failure)?;
        let result = async {
            while remaining > 0 {
                let bytes = next_part(&mut file, &mut remaining).await?;
                upload
                    .put_part(bytes.into())
                    .await
                    .map_err(storage_failure)?;
            }
            upload.complete().await.map_err(storage_failure)?;
            Ok(())
        }
        .await;
        if result.is_err() {
            let _ = upload.abort().await;
        }
        result
    }

    async fn read_bounded(
        &self,
        key: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ObjectAccessError> {
        let path = object_path(key)?;
        let result = self.store.get(&path).await.map_err(|err| match err {
            object_store::Error::NotFound { .. } => ObjectAccessError::NotFound,
            _ => ObjectAccessError::Unavailable,
        })?;
        if result.meta.size > max_bytes as u64 {
            return Err(ObjectAccessError::LimitExceeded);
        }
        let size = result.meta.size;
        let mut body = result.into_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = body
            .try_next()
            .await
            .map_err(|_| ObjectAccessError::Unavailable)?
        {
            if chunk.len() > max_bytes.saturating_sub(bytes.len()) {
                return Err(ObjectAccessError::LimitExceeded);
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.len() as u64 != size {
            return Err(ObjectAccessError::Corrupt);
        }
        Ok(bytes)
    }

    async fn get_range_stream(
        &self,
        key: &str,
        range: Range<u64>,
    ) -> Result<BoxStream<'static, Result<Bytes, ObjectAccessError>>, ObjectAccessError> {
        if range.is_empty() {
            return Err(ObjectAccessError::InvalidRange);
        }
        let result = self
            .store
            .get_opts(
                &object_path(key)?,
                GetOptions::new().with_range(Some(range.clone())),
            )
            .await
            .map_err(storage_failure)?;
        if result.range != range {
            return Err(ObjectAccessError::InvalidRange);
        }
        Ok(result.into_stream().map_err(storage_failure).boxed())
    }

    async fn delete(&self, key: &str) -> Result<(), ObjectAccessError> {
        self.store
            .delete(&object_path(key)?)
            .await
            .map_err(storage_failure)
    }
}

fn object_path(key: &str) -> Result<ObjectPath, ObjectAccessError> {
    let key = key.trim();
    if key.is_empty() || key.starts_with('/') || key.contains('\\') || key.contains("..") {
        return Err(ObjectAccessError::InvalidKey);
    }
    Ok(ObjectPath::from(key))
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    #[tokio::test]
    async fn local_storage_round_trips_bytes_with_prefix() {
        let root = std::env::temp_dir().join(format!("coland-object-storage-{}", Uuid::new_v4()));
        let config = ObjectStorageConfig::Local {
            root: root.clone(),
            prefix: "tenant-a".to_owned(),
        };
        let storage = build_object_storage(&config).unwrap();
        let key = storage.object_key_for_sha256(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        );

        storage
            .put(&key, Bytes::from_static(b"hello-object-storage"))
            .await
            .unwrap();

        assert_eq!(storage.backend_name(), "filesystem");
        assert_eq!(
            key,
            "tenant-a/sha256/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
        assert_eq!(
            storage.read_bounded(&key, usize::MAX).await.unwrap(),
            b"hello-object-storage".to_vec()
        );
        let streamed = storage
            .get_range_stream(&key, 6..12)
            .await
            .unwrap()
            .try_collect::<Vec<_>>()
            .await
            .unwrap()
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(streamed, b"object".to_vec());

        storage.delete(&key).await.unwrap();
        assert!(storage.read_bounded(&key, usize::MAX).await.is_err());
        let _ = std::fs::remove_dir_all(root);
    }
}
