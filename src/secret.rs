//! Mots de passe : hachage argon2id (format PHC) et vérification.
use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;

/// Un secret stocké est soit un haché argon2 (`$argon2id$...`), soit du texte en clair.
pub fn is_hash(s: &str) -> bool {
    s.starts_with("$argon2")
}

/// argon2id, paramètres par défaut de la crate (m = 19 Mio, t = 2, p = 1), sel aléatoire.
pub fn hash(password: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .expect("hachage argon2")
        .to_string()
}

/// Vérifie un mot de passe contre un haché PHC (les paramètres viennent du haché).
pub fn verify_hash(stored: &str, password: &str) -> bool {
    match PasswordHash::new(stored) {
        Ok(h) => Argon2::default().verify_password(password.as_bytes(), &h).is_ok(),
        Err(_) => false,
    }
}

/// Vérifie qu'un haché est bien formé (contrôle au chargement de la configuration).
pub fn valid_hash(stored: &str) -> bool {
    match PasswordHash::new(stored) {
        Ok(h) => h.salt.is_some() && h.hash.is_some() && argon2::Params::try_from(&h).is_ok(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let h = hash("s3cret");
        assert!(is_hash(&h) && h.starts_with("$argon2id$") && valid_hash(&h));
        assert!(verify_hash(&h, "s3cret"));
        assert!(!verify_hash(&h, "S3cret"));
        assert_ne!(h, hash("s3cret"), "le sel doit être aléatoire");
    }

    #[test]
    fn rejects_garbage() {
        assert!(!verify_hash("$argon2id$bidon", "x"));
        assert!(!valid_hash("$argon2id$bidon"));
        let h = hash("x");
        assert!(!valid_hash(&h[..h.len() - 10]), "haché tronqué");
    }
}
