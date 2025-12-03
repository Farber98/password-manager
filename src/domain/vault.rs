use argon2::{
    Argon2,
    password_hash::{
        Error, PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng,
    },
};

pub struct Vault {
    name: String,
    master_password_hash: String,
}

impl Vault {
    pub fn new(name: String, master_password: String) -> Result<Self, Error> {
        let salt = SaltString::generate(&mut OsRng);
        let hash = Argon2::default()
            .hash_password(master_password.as_bytes(), &salt)?
            .to_string();

        Ok(Self {
            name,
            master_password_hash: hash,
        })
    }

    pub(crate) fn from_persisted(name: String, master_password_hash: String) -> Self {
        Self {
            name,
            master_password_hash,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn master_password_hash(&self) -> &str {
        &self.master_password_hash
    }

    pub fn verify_master_password(&self, candidate: &str) -> bool {
        match PasswordHash::new(&self.master_password_hash) {
            Ok(parsed) => Argon2::default()
                .verify_password(candidate.as_bytes(), &parsed)
                .is_ok(),
            Err(_) => false,
        }
    }
}
