use std::path::PathBuf;
use std::{env, fs, io};

/// Diesel embeds the migration directory at compile time. Include additions
/// in Cargo's dependency tracking and in the identity of each test database.
fn main() -> io::Result<()> {
    println!("cargo:rerun-if-changed=migrations");
    let mut migrations = fs::read_dir("migrations")?
        .map(|entry| entry.map(|dir| dir.path()))
        .collect::<io::Result<Vec<_>>>()?;
    migrations.sort();
    let mut schema = String::new();
    for migration in migrations {
        if migration.is_dir() {
            let name = migration
                .file_name()
                .expect("migration folder")
                .to_string_lossy();
            schema.push_str(&format!("-- {name}\n"));
            schema.push_str(&fs::read_to_string(migration.join("up.sql"))?);
            schema.push('\n');
        }
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo OUT_DIR"));
    fs::write(out.join("migration-set.sql"), schema)
}
