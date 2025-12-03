use password_manager::{Vault, VaultStore};
use serial_test::serial;
use std::{fs, io, path::Path};
use tempfile::tempdir;

struct DirGuard {
    original: std::path::PathBuf,
}

impl DirGuard {
    fn change_to(path: &Path) -> io::Result<Self> {
        let original = std::env::current_dir()?;
        std::env::set_current_dir(path)?;
        Ok(Self { original })
    }
}

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.original);
    }
}

#[test]
#[serial]
fn create_vault_flow_persists_file() -> io::Result<()> {
    let (temp_dir, _guard, name, master_password) = persist_sample_vault()?;

    let stored = fs::read_to_string(temp_dir.path().join(format!("vaults/{name}.vault")))?;
    let lines: Vec<&str> = stored.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0], name.as_str());
    assert!(!lines[1].is_empty());
    assert_ne!(lines[1], master_password.as_str());

    Ok(())
}

#[test]
#[serial]
fn access_vault_flow_verifies_master_password() -> io::Result<()> {
    let (_temp_dir, _guard, name, master_password) = persist_sample_vault()?;

    let mut reloaded = VaultStore::new();
    reloaded.load_all()?;

    let vault = reloaded
        .get_vault(&name)
        .expect("vault should be present after load");
    assert!(vault.verify_master_password(&master_password));
    assert!(!vault.verify_master_password("wrong-password"));

    Ok(())
}

#[test]
#[serial]
fn delete_vault_flow_removes_file_and_entry() -> io::Result<()> {
    let (temp_dir, _guard, name, _master_password) = persist_sample_vault()?;

    let mut store = VaultStore::new();
    store.load_all()?;
    assert!(store.get_vault(&name).is_some());

    store.remove_vault(&name)?;

    assert!(store.get_vault(&name).is_none());
    assert!(
        !temp_dir
            .path()
            .join(format!("vaults/{name}.vault"))
            .exists()
    );

    Ok(())
}

fn persist_sample_vault() -> io::Result<(tempfile::TempDir, DirGuard, String, String)> {
    let temp_dir = tempdir()?;
    let guard = DirGuard::change_to(temp_dir.path())?;

    let mut store = VaultStore::new();
    let name = "integration".to_string();
    let master_password = "secret".to_string();

    let vault = Vault::new(name.clone(), master_password.clone())
        .expect("argon2 should hash the sample master password");
    store.add_vault(vault);
    store.persist_vault(&name)?;

    Ok((temp_dir, guard, name, master_password))
}
