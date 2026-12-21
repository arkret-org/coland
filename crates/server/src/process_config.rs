//! Process-facing deployment configuration input.
//!
//! Binaries own ambient environment, `.env`, command-line configuration files,
//! and secret-file indirection. Library crates receive only an explicit map of
//! resolved values and therefore remain independent of process-global state.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use coland_http::config::{AppConfig, StartupOverrides};
use rustls::RootCertStore;

const CONFIG_ARG: &str = "--config";
const NO_ENV_OVERRIDES_ARG: &str = "--no-env-overrides";
const FILE_BACKED_SECRETS: &[&str] = &[
    "COLAND_KEYSTORE_MASTER_KEY",
    "COLAND_STATION_SIGNING_KEY",
    "COLAND_OBJECT_STORAGE_S3_SECRET_ACCESS_KEY",
    "COLAND_OBJECT_STORAGE_S3_SESSION_TOKEN",
    "COLAND_LIVEKIT_FOCI",
    "COLAND_LIVEKIT_API_SECRET",
    "COLAND_LIVEKIT_ADMISSION_TOKEN",
    "COLAND_INTERNAL_AUTHORITY_SHARED_SECRET",
    "COLAND_EMBEDDED_WEBVH_REGISTRATION_BEARER",
    "COLAND_EXTERNAL_WEBVH_REGISTRATION_BEARER",
    "COLAND_TURN_SHARED_SECRET",
    "COLAND_TURN_PSEUDONYM_SECRET",
];

/// Install one immutable trust policy before the first operator or server request.
pub fn station(args: &[String], startup: StartupOverrides) -> anyhow::Result<AppConfig> {
    let values = load(args)?;
    let mut config = AppConfig::from_values(&values, startup)?;
    config.egress_policy.tls_roots =
        trust_store(&values, hermetic(args))?.map(|store| store.roots.into());
    coland_http::security::install_network_policy(&config)?;
    Ok(config)
}

fn hermetic(args: &[String]) -> bool {
    args.iter().any(|arg| arg == NO_ENV_OVERRIDES_ARG)
}

fn trust_store(
    values: &BTreeMap<String, String>,
    hermetic: bool,
) -> anyhow::Result<Option<RootCertStore>> {
    let file = non_empty(values, "SSL_CERT_FILE").map(PathBuf::from);
    let dirs = non_empty(values, "SSL_CERT_DIR");
    if file.is_none() && dirs.is_none() {
        // A native verifier may consult SSL_CERT_* internally. A hermetic
        // invocation must not inherit those settings even indirectly.
        return Ok(hermetic
            .then(|| RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())));
    }
    let mut roots = RootCertStore::empty();
    let mut add = |file: Option<&Path>, dir: Option<&Path>| -> anyhow::Result<()> {
        let loaded = rustls_native_certs::load_certs_from_paths(file, dir);
        anyhow::ensure!(
            loaded.errors.is_empty(),
            "cannot load explicit SSL_CERT_FILE or SSL_CERT_DIR: {:?}",
            loaded.errors
        );
        anyhow::ensure!(
            file.is_none() || !loaded.certs.is_empty(),
            "SSL_CERT_FILE contains no certificates"
        );
        for certificate in loaded.certs {
            roots.add(certificate)?;
        }
        Ok(())
    };
    if let Some(path) = file.as_deref() {
        add(Some(path), None)?;
    }
    if let Some(paths) = dirs {
        for path in std::env::split_paths(&paths) {
            anyhow::ensure!(!path.as_os_str().is_empty(), "empty SSL_CERT_DIR path");
            add(None, Some(&path))?;
        }
    }
    anyhow::ensure!(
        !roots.is_empty(),
        "explicit TLS trust store contains no certificates"
    );
    Ok(Some(roots))
}

/// Read and resolve deployment configuration for a server process.
pub fn load(args: &[String]) -> anyhow::Result<BTreeMap<String, String>> {
    let mut values = merge(
        args,
        if hermetic(args) {
            Vec::new()
        } else {
            ambient_environment()
        },
    )?;
    resolve_secret_files(&mut values)?;
    Ok(values)
}

fn merge(
    args: &[String],
    ambient: Vec<(String, String)>,
) -> anyhow::Result<BTreeMap<String, String>> {
    let mut values = BTreeMap::new();
    let Some(config_path) = config_path_from_args(args)? else {
        anyhow::ensure!(!hermetic(args), "--no-env-overrides requires --config");
        // A local `.env` is a development convenience. Ambient values retain
        // precedence, matching dotenvy's historical behaviour.
        if let Ok(iter) = dotenvy::dotenv_iter() {
            for entry in iter.flatten() {
                values.insert(entry.0, entry.1);
            }
        }
        values.extend(ambient);
        return Ok(values);
    };

    values.extend(read_config_file(&config_path, hermetic(args))?);
    if !hermetic(args) {
        values.extend(ambient);
    }
    Ok(values)
}

fn resolve_secret_files(values: &mut BTreeMap<String, String>) -> anyhow::Result<()> {
    for name in FILE_BACKED_SECRETS {
        let file_name = format!("{name}_FILE");
        let resolved = resolve_value_or_file(
            name,
            &file_name,
            non_empty(values, name).as_deref(),
            non_empty(values, &file_name).as_deref(),
        )?;
        match resolved {
            Some(value) => {
                values.insert((*name).to_owned(), value);
            }
            None => {
                values.remove(*name);
            }
        }
    }
    Ok(())
}

fn resolve_value_or_file(
    name: &str,
    file_name: &str,
    direct: Option<&str>,
    file_path: Option<&str>,
) -> anyhow::Result<Option<String>> {
    let file_value = match file_path {
        Some(path) => {
            let raw = std::fs::read_to_string(path).map_err(|error| {
                anyhow::anyhow!(
                    "{file_name} points to {path:?} but the file could not be read: {error}"
                )
            })?;
            let value = raw.trim();
            anyhow::ensure!(
                !value.is_empty(),
                "{file_name} points to an empty secret file"
            );
            Some(value.to_owned())
        }
        None => None,
    };
    match (direct.map(ToOwned::to_owned), file_value) {
        (None, None) => Ok(None),
        (Some(value), None) | (None, Some(value)) => Ok(Some(value)),
        (Some(_), Some(_)) => {
            anyhow::bail!("{name} and {file_name} are both set; pick one")
        }
    }
}

fn ambient_environment() -> Vec<(String, String)> {
    std::env::vars()
        .filter(|(key, _)| is_allowed_config_key(key))
        .collect()
}

/// Value of the `--name value` / `--name=value` command-line flag, if present.
///
/// Every binary in this crate parses its own flags this way; the one
/// implementation lives here next to the rest of the process-facing argument
/// handling so the two accepted spellings cannot drift apart.
pub fn arg_value(args: &[String], name: &str) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == name {
            return iter.next().cloned();
        }
        if let Some(value) = arg.strip_prefix(&format!("{name}=")) {
            return Some(value.to_owned());
        }
    }
    None
}

fn config_path_from_args(args: &[String]) -> anyhow::Result<Option<PathBuf>> {
    let mut index = 1;
    while index < args.len() {
        let arg = &args[index];
        if arg == CONFIG_ARG {
            let value = args
                .get(index + 1)
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| anyhow::anyhow!("--config requires a file path"))?;
            return Ok(Some(PathBuf::from(value)));
        }
        if let Some(value) = arg.strip_prefix("--config=") {
            anyhow::ensure!(!value.trim().is_empty(), "--config requires a file path");
            return Ok(Some(PathBuf::from(value)));
        }
        index += 1;
    }
    Ok(None)
}

fn read_config_file(path: &Path, hermetic: bool) -> anyhow::Result<Vec<(String, String)>> {
    let mut values = Vec::new();
    let contents = std::fs::read_to_string(path)
        .map_err(|error| anyhow::anyhow!("failed to read config {}: {error}", path.display()))?;
    // dotenvy expands $NAME from the process even in its iterator API. In
    // file-only mode dollar signs are data, including in passwords.
    let mut marker = String::from("__COLAND_LITERAL_DOLLAR__");
    while contents.contains(&marker) {
        marker.push('_');
    }
    let input = if hermetic {
        contents.replace('$', &marker)
    } else {
        contents
    };
    for entry in dotenvy::from_read_iter(input.as_bytes()) {
        let (key, value) = entry.map_err(|error| {
            anyhow::anyhow!("failed to parse config {}: {error}", path.display())
        })?;
        anyhow::ensure!(
            is_allowed_config_key(&key),
            "config {} contains unsupported key {key}; expected a supported Station configuration key",
            path.display()
        );
        values.push((
            key,
            if hermetic {
                value.replace(&marker, "$")
            } else {
                value
            },
        ));
    }
    Ok(values)
}

fn is_allowed_config_key(key: &str) -> bool {
    #[cfg(feature = "conformance-harness")]
    if key == "COTEST_AGENT_HISTORY_HANDOFF" {
        return true;
    }
    key.starts_with("COLAND_")
        || matches!(
            key,
            "DATABASE_URL"
                | "RUST_LOG"
                | "ARKRET_PQ_TLS_DEPLOYMENT_PROBE"
                | "SSL_CERT_FILE"
                | "SSL_CERT_DIR"
        )
}

fn non_empty(values: &BTreeMap<String, String>, name: &str) -> Option<String> {
    values
        .get(name)
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ambient(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn write_file(name: &str, contents: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "coland-process-config-{}-{name}",
            std::process::id()
        ));
        std::fs::write(&path, contents).expect("write test file");
        path
    }

    #[test]
    fn ambient_wins_over_config_file() {
        let path = write_file("ambient-wins.env", "COLAND_TRUST_DOMAIN=from-file\n");
        let args = vec![
            "coland".into(),
            "--config".into(),
            path.display().to_string(),
        ];
        let values = merge(&args, ambient(&[("COLAND_TRUST_DOMAIN", "from-env")])).unwrap();
        assert_eq!(
            values.get("COLAND_TRUST_DOMAIN").map(String::as_str),
            Some("from-env")
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn no_env_overrides_makes_file_authoritative() {
        let path = write_file("file-wins.env", "COLAND_TRUST_DOMAIN=from-file\n");
        let args = vec![
            "coland".into(),
            "--config".into(),
            path.display().to_string(),
            "--no-env-overrides".into(),
        ];
        let values = merge(
            &args,
            ambient(&[
                ("COLAND_TRUST_DOMAIN", "from-env"),
                ("COLAND_BIND", "from-env"),
            ]),
        )
        .unwrap();
        assert_eq!(
            values.get("COLAND_TRUST_DOMAIN").map(String::as_str),
            Some("from-file")
        );
        assert!(!values.contains_key("COLAND_BIND"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn unsupported_config_key_is_rejected() {
        let path = write_file("bad-key.env", "NOT_COLAND_ANYTHING=1\n");
        let args = vec![
            "coland".into(),
            "--config".into(),
            path.display().to_string(),
        ];
        let error = merge(&args, Vec::new()).unwrap_err();
        assert!(error.to_string().contains("unsupported key"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn missing_config_path_is_rejected() {
        let error = merge(&["coland".into(), "--config".into()], Vec::new()).unwrap_err();
        assert!(error.to_string().contains("--config requires a file path"));
    }

    #[test]
    fn secret_file_is_resolved_before_values_reach_library_crates() {
        let path = write_file("secret", "from-file\n");
        let mut values = BTreeMap::from([(
            "COLAND_TURN_SHARED_SECRET_FILE".to_owned(),
            path.display().to_string(),
        )]);
        resolve_secret_files(&mut values).unwrap();
        assert_eq!(
            values.get("COLAND_TURN_SHARED_SECRET").map(String::as_str),
            Some("from-file")
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn media_secrets_are_resolved_independently() {
        let turn = write_file("turn-pseudonym", "pseudonym\n");
        let admission = write_file("livekit-admission", "admission\n");
        let mut values = BTreeMap::from([
            ("COLAND_TURN_SHARED_SECRET".to_owned(), "turn".to_owned()),
            (
                "COLAND_TURN_PSEUDONYM_SECRET_FILE".to_owned(),
                turn.display().to_string(),
            ),
            (
                "COLAND_LIVEKIT_ADMISSION_TOKEN_FILE".to_owned(),
                admission.display().to_string(),
            ),
        ]);
        resolve_secret_files(&mut values).unwrap();
        assert_eq!(values["COLAND_TURN_SHARED_SECRET"], "turn");
        assert_eq!(values["COLAND_TURN_PSEUDONYM_SECRET"], "pseudonym");
        assert_eq!(values["COLAND_LIVEKIT_ADMISSION_TOKEN"], "admission");
        assert!(!values.contains_key("COLAND_LIVEKIT_API_SECRET"));
        std::fs::remove_file(turn).unwrap();
        std::fs::remove_file(admission).unwrap();
    }

    #[test]
    fn direct_and_file_secret_sources_are_mutually_exclusive() {
        let path = write_file("conflicting-secret", "from-file\n");
        let mut values = BTreeMap::from([
            ("COLAND_TURN_SHARED_SECRET".to_owned(), "direct".to_owned()),
            (
                "COLAND_TURN_SHARED_SECRET_FILE".to_owned(),
                path.display().to_string(),
            ),
        ]);
        let error = resolve_secret_files(&mut values).unwrap_err();
        assert!(error.to_string().contains("both set"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn empty_secret_file_is_rejected() {
        let path = write_file("empty-secret", "  \n");
        let error = resolve_value_or_file(
            "COLAND_INTERNAL_AUTHORITY_SHARED_SECRET",
            "COLAND_INTERNAL_AUTHORITY_SHARED_SECRET_FILE",
            None,
            Some(path.to_str().unwrap()),
        )
        .unwrap_err();
        assert!(error.to_string().contains("empty secret file"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn file_only_trust_ignores_ambient_paths_and_expansion() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("station.env");
        std::fs::write(&path, "COLAND_BIND=$PATH\n").unwrap();
        let args = vec![
            "coland".into(),
            format!("--config={}", path.display()),
            "--no-env-overrides".into(),
        ];
        let values = merge(
            &args,
            ambient(&[
                ("SSL_CERT_FILE", "missing.pem"),
                ("SSL_CERT_DIR", "missing-dir"),
                ("COLAND_CONFORMANCE_PRIVATE_EFFECTS_PAUSE_FILE", "outside"),
                ("COTEST_AGENT_HISTORY_HANDOFF", "127.0.0.1:9"),
            ]),
        )
        .unwrap();
        assert_eq!(
            values,
            BTreeMap::from([("COLAND_BIND".into(), "$PATH".into())])
        );
        let roots = trust_store(&values, true).unwrap().unwrap();
        assert_eq!(roots.roots, webpki_roots::TLS_SERVER_ROOTS);
        assert!(merge(&["coland".into(), "--no-env-overrides".into()], Vec::new()).is_err());
    }

    #[test]
    fn explicit_roots_are_frozen_and_invalid_paths_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, include_bytes!("../tests/fixtures/outbox-test-ca.pem")).unwrap();
        let mut values = BTreeMap::from([("SSL_CERT_FILE".to_owned(), ca.display().to_string())]);
        let roots = trust_store(&values, false).unwrap().unwrap();
        assert_eq!(roots.len(), 1);
        let from_dir =
            BTreeMap::from([("SSL_CERT_DIR".to_owned(), dir.path().display().to_string())]);
        assert_eq!(
            roots.roots,
            trust_store(&from_dir, true).unwrap().unwrap().roots
        );
        values.insert(
            "SSL_CERT_DIR".into(),
            dir.path().join("missing").display().to_string(),
        );
        assert!(trust_store(&values, false).is_err());
        std::fs::write(&ca, b"invalid").unwrap();
        assert!(trust_store(&from_dir, false).is_err());
        assert_eq!(roots.len(), 1);
    }
}
