use super::Vault;
use std::{collections::HashMap, fs, io, path::Path};

#[derive(Default)]
pub struct VaultStore {
    vaults: HashMap<String, Vault>,
}

impl VaultStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.vaults.is_empty()
    }

    pub fn add_vault(&mut self, vault: Vault) {
        self.vaults.insert(vault.name().to_string(), vault);
    }

    pub fn vault_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.vaults.keys().cloned().collect();
        names.sort();
        names
    }

    pub fn get_vault(&self, name: &str) -> Option<&Vault> {
        self.vaults.get(name)
    }

    pub fn persist_vault(&self, name: &str) -> io::Result<()> {
        let vault = self.get_vault(name).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("vault \"{}\" missing", name),
            )
        })?;

        let dir = Path::new("vaults");
        fs::create_dir_all(dir)?;
        let file_path = dir.join(format!("{}.vault", vault.name()));
        let payload = format!(
            "{}\n{}\n{}",
            vault.name(),
            vault.salt_b64(),
            vault.master_password_hash_b64()
        );
        fs::write(file_path, payload)
    }

    pub fn load_all(&mut self) -> io::Result<()> {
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

    pub fn load_vault(&mut self, name: &str) -> io::Result<()> {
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

    pub fn remove_vault(&mut self, name: &str) -> io::Result<()> {
        let vault = self.vaults.remove(name).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("vault \"{}\" missing", name),
            )
        })?;

        let path = Path::new("vaults").join(format!("{}.vault", vault.name()));
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => {
                self.vaults.insert(name.to_string(), vault);
                Err(err)
            }
        }
    }
}
