use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};

pub struct Vault {
    name: String,
    salt_b64: String,
    master_password_hash_b64: String,
}

impl Vault {
    pub fn new(name: String, master_password: String) -> Self {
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

    pub(crate) fn from_persisted(
        name: String,
        salt_b64: String,
        master_password_hash_b64: String,
    ) -> Self {
        Self {
            name,
            salt_b64,
            master_password_hash_b64,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn salt_b64(&self) -> &str {
        &self.salt_b64
    }

    pub(crate) fn master_password_hash_b64(&self) -> &str {
        &self.master_password_hash_b64
    }

    pub fn verify_master_password(&self, candidate: &str) -> bool {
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
