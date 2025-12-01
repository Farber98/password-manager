use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

fn main() {
    // Load existing vaults from /vaults directory
    let mut vault_store = VaultStore::new();
    if let Err(err) = vault_store.load_all() {
        eprintln!("warning: failed to load vaults: {}", err);
    }

    println!("Password Manager");
    println!("1. create a vault");
    println!("2. access a vault");
    print!("choice: ");
    io::stdout().flush().unwrap();

    let mut choice = String::new();
    io::stdin()
        .read_line(&mut choice)
        .expect("failed to read choice");

    match choice.trim() {
        "1" => create_vault(&mut vault_store),
        "2" => {
            if let Err(err) = access_vault(&mut vault_store) {
                println!("failed to access vault: {}", err);
            }
        }
        _ => println!("invalid option"),
    }
}

fn create_vault(store: &mut VaultStore) {
    print!("name for the vault: ");
    io::stdout().flush().unwrap();
    let mut name: String = String::new();
    io::stdin()
        .read_line(&mut name)
        .expect("failed to read vault name");

    print!("master password for the vault: ");
    io::stdout().flush().unwrap();
    let mut master_password: String = String::new();
    io::stdin()
        .read_line(&mut master_password)
        .expect("failed to read vault master password");

    let name = name.trim().to_string();
    let master_password = master_password.trim().to_string();

    let vault = Vault::new(name.clone(), master_password.clone());
    store.add_vault(vault);

    match store.persist_vault(&name) {
        Ok(()) => println!("vault \"{}\" created successfully", name),
        Err(err) => println!("failed to persist vault \"{}\": {}", name, err),
    }
}

fn access_vault(store: &mut VaultStore) -> io::Result<()> {
    if store.is_empty() {
        println!("no vaults available. create one first.");
        return Ok(());
    }

    let names = store.vault_names();
    println!("Available vaults:");
    for (idx, vault_name) in names.iter().enumerate() {
        println!("{}: {}", idx + 1, vault_name);
    }

    print!("select vault by number: ");
    io::stdout().flush().unwrap();
    let mut raw_selection = String::new();
    io::stdin().read_line(&mut raw_selection)?;
    let selection = raw_selection.trim();

    let index = match selection.parse::<usize>() {
        Ok(idx) if idx >= 1 && idx <= names.len() => idx,
        _ => {
            println!("invalid selection \"{}\"", selection);
            return Ok(());
        }
    };

    let chosen_name = names[index - 1].clone();

    if store.get_vault(&chosen_name).is_none() {
        if let Err(err) = store.load_vault(&chosen_name) {
            println!("failed to load vault \"{}\": {}", chosen_name, err);
            return Ok(());
        }
    }

    let vault = match store.get_vault(&chosen_name) {
        Some(vault) => vault,
        None => {
            println!("vault \"{}\" could not be accessed", chosen_name);
            return Ok(());
        }
    };

    print!("master password: ");
    io::stdout().flush().unwrap();
    let mut candidate = String::new();
    io::stdin().read_line(&mut candidate)?;
    let candidate = candidate.trim();

    if vault.verify_master_password(candidate) {
        println!("vault \"{}\" unlocked!", chosen_name);
    } else {
        println!("invalid master password for \"{}\"", chosen_name);
    }

    Ok(())
}

struct VaultStore {
    vaults: HashMap<String, Vault>,
}

impl VaultStore {
    fn new() -> Self {
        Self {
            vaults: HashMap::new(),
        }
    }
    fn is_empty(&self) -> bool {
        self.vaults.is_empty()
    }

    fn add_vault(&mut self, vault: Vault) {
        self.vaults.insert(vault.name.clone(), vault);
    }

    fn vault_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.vaults.keys().cloned().collect();
        names.sort();
        names
    }

    fn get_vault(&self, name: &str) -> Option<&Vault> {
        self.vaults.get(name)
    }

    fn persist_vault(&self, name: &str) -> io::Result<()> {
        let vault = self.get_vault(name).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("vault \"{}\" missing", name),
            )
        })?;

        let dir = Path::new("vaults");
        fs::create_dir_all(dir)?;
        let file_path = dir.join(format!("{}.vault", vault.name));
        let payload = format!(
            "{}\n{}\n{}",
            vault.name, vault.salt_b64, vault.master_password_hash_b64
        );
        fs::write(file_path, payload)
    }

    fn load_all(&mut self) -> io::Result<()> {
        let dir = Path::new("vaults");
        if !dir.exists() {
            return Ok(());
        }

        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if !entry.file_type()?.is_file() {
                continue;
            }
            if let Err(err) = self.load_vault_from_file(&path) {
                eprintln!("warning: skipped {:?}: {}", path, err);
            }
        }

        Ok(())
    }

    fn load_vault(&mut self, name: &str) -> io::Result<()> {
        let path = Path::new("vaults").join(format!("{}.vault", name));
        self.load_vault_from_file(&path)
    }

    fn load_vault_from_file(&mut self, path: &Path) -> io::Result<()> {
        let data = fs::read_to_string(path)?;
        let mut lines = data.lines();

        let name = lines
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing vault name"))?
            .to_string();
        let salt_b64 = lines
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing salt"))?
            .to_string();
        let master_password_hash_b64 = lines
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing hash"))?
            .to_string();

        self.add_vault(Vault::from_persisted(
            name,
            salt_b64,
            master_password_hash_b64,
        ));
        Ok(())
    }
}

struct Vault {
    name: String,
    salt_b64: String,
    master_password_hash_b64: String,
}

impl Vault {
    fn new(name: String, master_password: String) -> Self {
        let salt = SaltString::generate(&mut OsRng);
        let hash = Argon2::default()
            .hash_password(master_password.as_bytes(), &salt)
            .expect("hash failure")
            .to_string();

        Self {
            name,
            salt_b64: salt.to_string(),
            master_password_hash_b64: STANDARD.encode(hash),
        }
    }

    fn from_persisted(name: String, salt_b64: String, master_password_hash_b64: String) -> Self {
        Self {
            name,
            salt_b64,
            master_password_hash_b64,
        }
    }

    fn verify_master_password(&self, candidate: &str) -> bool {
        let decoded = match STANDARD.decode(&self.master_password_hash_b64) {
            Ok(bytes) => bytes,
            Err(_) => return false,
        };
        let hash_string = match String::from_utf8(decoded) {
            Ok(text) => text,
            Err(_) => return false,
        };
        let parsed = match PasswordHash::new(&hash_string) {
            Ok(hash) => hash,
            Err(_) => return false,
        };
        Argon2::default()
            .verify_password(candidate.as_bytes(), &parsed)
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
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
    fn create_vault_flow_persists_file() -> io::Result<()> {
        let (temp_dir, _guard, name, master_password) = persist_sample_vault()?;

        let stored = fs::read_to_string(temp_dir.path().join(format!("vaults/{name}.vault")))?;
        let lines: Vec<&str> = stored.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], name.as_str());
        assert!(!lines[1].is_empty());
        assert!(!lines[2].is_empty());
        assert_ne!(lines[2], master_password.as_str());

        Ok(())
    }

    #[test]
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

    fn persist_sample_vault() -> io::Result<(tempfile::TempDir, DirGuard, String, String)> {
        let temp_dir = tempdir()?;
        let guard = DirGuard::change_to(temp_dir.path())?;

        let mut store = VaultStore::new();
        let name = "integration".to_string();
        let master_password = "secret".to_string();

        store.add_vault(Vault::new(name.clone(), master_password.clone()));
        store.persist_vault(&name)?;

        Ok((temp_dir, guard, name, master_password))
    }
}
