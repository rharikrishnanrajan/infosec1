use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use std::collections::HashMap;
use std::path::Path;

pub const MAX_UPLOAD_BYTES: usize = 50 * 1024 * 1024;
pub const MAX_BODY_BYTES: usize = 55 * 1024 * 1024;
pub const DEFAULT_TOKEN_MINUTES: i64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailMode {
    Smtp,
    Log,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub app_env: String,
    pub is_prod: bool,
    pub database_url: String,
    pub supabase_url: String,
    pub supabase_secret_key: String,
    pub supabase_bucket: String,
    /// Decoded HS256 secret bytes.
    pub jwt_secret: Vec<u8>,
    pub active_key_id: String,
    pub encryption_keys: HashMap<String, [u8; 32]>,
    pub admin_email: Option<String>,
    pub admin_password: Option<String>,
    pub smtp_host: Option<String>,
    pub smtp_port: Option<u16>,
    pub smtp_username: Option<String>,
    pub smtp_password: Option<String>,
    pub mail_from: Option<String>,
    pub mail_reply_to: Option<String>,
    pub mail_mode: MailMode,
    pub app_frontend_url: String,
    pub cors_allowed_origins: Vec<String>,
    pub swagger_enabled: bool,
    pub legal_terms_version: String,
    pub legal_privacy_version: String,
    pub reset_token_minutes: i64,
    pub invite_token_hours: i64,
    pub access_token_minutes: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("missing required environment variable(s): {0}")]
    Missing(String),
    #[error("invalid environment variable {0}: {1}")]
    Invalid(String, String),
}

fn decode_b64(value: &str) -> Result<Vec<u8>, String> {
    STANDARD
        .decode(value)
        .or_else(|_| STANDARD_NO_PAD.decode(value))
        .map_err(|_| "not valid base64".to_string())
}

fn parse_u16_opt<F>(get: &F, name: &str) -> Result<Option<u16>, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match get(name) {
        Some(v) => v
            .parse::<u16>()
            .map(Some)
            .map_err(|_| ConfigError::Invalid(name.to_string(), "not a valid port".to_string())),
        None => Ok(None),
    }
}

fn parse_i64_or<F>(
    get: &F,
    name: &str,
    default: i64,
    min: i64,
    max: i64,
) -> Result<i64, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match get(name) {
        Some(v) => {
            let parsed = v.parse::<i64>().map_err(|_| {
                ConfigError::Invalid(name.to_string(), "not a valid number".to_string())
            })?;
            if parsed < min || parsed > max {
                return Err(ConfigError::Invalid(
                    name.to_string(),
                    format!("must be between {min} and {max}"),
                ));
            }
            Ok(parsed)
        }
        None => Ok(default),
    }
}

impl Config {
    /// Loads configuration from the process environment after loading a local `.env` file
    /// (current directory or, when run from `backend/`, the repository root `../.env`).
    /// Never logs values.
    pub fn from_env() -> Result<Config, ConfigError> {
        let cwd_env = Path::new(".env");
        let parent_env = Path::new("../.env");
        if cwd_env.is_file() {
            let _ = dotenvy::from_path(cwd_env);
        } else if parent_env.is_file() {
            let _ = dotenvy::from_path(parent_env);
        }
        let lookup = |name: &str| std::env::var(name).ok();
        let names = std::env::vars().map(|(k, _)| k);
        Config::from_lookup_with_names(&lookup, names)
    }

    /// Reads all variables through the supplied lookup. Useful for tests. Only the active
    /// encryption key is discovered; use `from_lookup_with_names` when additional
    /// `FILE_ENCRYPTION_KEY_<ID>` names must be included.
    pub fn from_lookup<F>(lookup: &F) -> Result<Config, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        Config::from_lookup_with_names(lookup, std::iter::empty::<String>())
    }

    /// Reads all variables through the supplied lookup plus a list of variable names to
    /// probe for additional `FILE_ENCRYPTION_KEY_<ID>` entries.
    pub fn from_lookup_with_names<F, I, S>(lookup: &F, names: I) -> Result<Config, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let get = |name: &str| {
            lookup(name)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let app_env = get("APP_ENV").unwrap_or_else(|| "dev".to_string());
        let is_prod = app_env.eq_ignore_ascii_case("prod");
        let mut missing: Vec<&'static str> = Vec::new();

        let req = |name: &'static str, missing: &mut Vec<&'static str>| -> String {
            match get(name) {
                Some(v) => v,
                None => {
                    missing.push(name);
                    String::new()
                }
            }
        };

        let database_url = req("DATABASE_URL", &mut missing);
        let supabase_url = req("SUPABASE_URL", &mut missing);
        let supabase_secret_key = req("SUPABASE_SECRET_KEY", &mut missing);
        let supabase_bucket = req("SUPABASE_BUCKET", &mut missing);
        let jwt_secret_raw = req("JWT_SECRET", &mut missing);
        let active_key_id_raw = req("FILE_ENCRYPTION_ACTIVE_KEY_ID", &mut missing);
        let frontend_url = if is_prod {
            req("APP_FRONTEND_URL", &mut missing)
        } else {
            get("APP_FRONTEND_URL").unwrap_or_else(|| "http://localhost:5173".to_string())
        };
        let cors_raw = if is_prod {
            req("APP_CORS_ALLOWED_ORIGINS", &mut missing)
        } else {
            get("APP_CORS_ALLOWED_ORIGINS").unwrap_or_else(|| "http://localhost:5173".to_string())
        };

        if !missing.is_empty() {
            return Err(ConfigError::Missing(missing.join(", ")));
        }

        let jwt_secret = decode_b64(&jwt_secret_raw)
            .map_err(|e| ConfigError::Invalid("JWT_SECRET".to_string(), e))?;
        if jwt_secret.len() < 32 {
            return Err(ConfigError::Invalid(
                "JWT_SECRET".to_string(),
                "must decode to at least 32 bytes".to_string(),
            ));
        }

        let active_key_id = active_key_id_raw.to_ascii_lowercase();
        let mut encryption_keys: HashMap<String, [u8; 32]> = HashMap::new();
        // Collect FILE_ENCRYPTION_KEY_<ID> values through the supplied lookup/name list.
        let mut key_names: Vec<String> = Vec::new();
        key_names.push(format!(
            "FILE_ENCRYPTION_KEY_{}",
            active_key_id_raw.to_ascii_uppercase()
        ));
        for name in names {
            let k = name.as_ref();
            if k.starts_with("FILE_ENCRYPTION_KEY_") && !key_names.iter().any(|n| n == k) {
                key_names.push(k.to_string());
            }
        }
        key_names.sort();
        key_names.dedup();
        for name in key_names {
            let Some(raw) = get(&name) else { continue };
            let id = name
                .trim_start_matches("FILE_ENCRYPTION_KEY_")
                .to_ascii_lowercase();
            if id.is_empty() {
                continue;
            }
            let bytes = decode_b64(&raw).map_err(|e| ConfigError::Invalid(name.clone(), e))?;
            let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                ConfigError::Invalid(name.clone(), "must decode to exactly 32 bytes".to_string())
            })?;
            encryption_keys.insert(id, arr);
        }
        if !encryption_keys.contains_key(&active_key_id) {
            return Err(ConfigError::Invalid(
                "FILE_ENCRYPTION_KEY_<ID>".to_string(),
                format!(
                    "active key id '{}' has no matching FILE_ENCRYPTION_KEY_<ID> variable",
                    active_key_id
                ),
            ));
        }

        let smtp_host = get("SMTP_HOST");
        let smtp_port = parse_u16_opt(&get, "SMTP_PORT")?;
        let smtp_username = get("SMTP_USERNAME");
        let smtp_password = get("SMTP_PASSWORD");
        let mail_from = get("MAIL_FROM");
        let mail_reply_to = get("MAIL_REPLY_TO");

        let mail_mode_raw = get("APP_MAIL_MODE").unwrap_or_else(|| {
            if is_prod {
                String::new()
            } else {
                "log".to_string()
            }
        });
        let mail_mode = match mail_mode_raw.to_ascii_lowercase().as_str() {
            "smtp" => MailMode::Smtp,
            "log" => MailMode::Log,
            "" => {
                if is_prod {
                    return Err(ConfigError::Missing("APP_MAIL_MODE".to_string()));
                }
                MailMode::Log
            }
            other => {
                return Err(ConfigError::Invalid(
                    "APP_MAIL_MODE".to_string(),
                    format!("unknown mode '{other}'"),
                ))
            }
        };

        if is_prod {
            if mail_mode == MailMode::Log {
                return Err(ConfigError::Invalid(
                    "APP_MAIL_MODE".to_string(),
                    "log mode is refused in prod".to_string(),
                ));
            }
            let mut smtp_missing: Vec<&'static str> = Vec::new();
            if smtp_host.is_none() {
                smtp_missing.push("SMTP_HOST");
            }
            if smtp_port.is_none() {
                smtp_missing.push("SMTP_PORT");
            }
            if smtp_username.is_none() {
                smtp_missing.push("SMTP_USERNAME");
            }
            if smtp_password.is_none() {
                smtp_missing.push("SMTP_PASSWORD");
            }
            if mail_from.is_none() {
                smtp_missing.push("MAIL_FROM");
            }
            if !smtp_missing.is_empty() {
                return Err(ConfigError::Missing(smtp_missing.join(", ")));
            }
            if !frontend_url.starts_with("https://") {
                return Err(ConfigError::Invalid(
                    "APP_FRONTEND_URL".to_string(),
                    "must use HTTPS in prod".to_string(),
                ));
            }
        }

        let cors_allowed_origins: Vec<String> = cors_raw
            .split(',')
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if cors_allowed_origins.is_empty() {
            return Err(ConfigError::Invalid(
                "APP_CORS_ALLOWED_ORIGINS".to_string(),
                "must contain at least one origin".to_string(),
            ));
        }
        if cors_allowed_origins.iter().any(|o| o == "*") {
            return Err(ConfigError::Invalid(
                "APP_CORS_ALLOWED_ORIGINS".to_string(),
                "wildcard origin is not allowed".to_string(),
            ));
        }

        let legal_terms_version =
            get("APP_LEGAL_TERMS_VERSION").unwrap_or_else(|| "1.0".to_string());
        let legal_privacy_version =
            get("APP_LEGAL_PRIVACY_VERSION").unwrap_or_else(|| "1.0".to_string());

        let swagger_enabled = match get("SWAGGER_ENABLED") {
            Some(v) => matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes"),
            None => !is_prod,
        };

        let reset_token_minutes = parse_i64_or(&get, "APP_RESET_TOKEN_MINUTES", 30, 1, 1440)?;
        let invite_token_hours = parse_i64_or(&get, "APP_INVITE_TOKEN_HOURS", 72, 1, 720)?;
        let access_token_minutes = parse_i64_or(
            &get,
            "APP_ACCESS_TOKEN_MINUTES",
            DEFAULT_TOKEN_MINUTES,
            5,
            1440,
        )?;

        let admin_email = get("ADMIN_EMAIL");
        let admin_password = get("ADMIN_PASSWORD");

        Ok(Config {
            app_env,
            is_prod,
            database_url,
            supabase_url: supabase_url.trim_end_matches('/').to_string(),
            supabase_secret_key,
            supabase_bucket,
            jwt_secret,
            active_key_id,
            encryption_keys,
            admin_email,
            admin_password,
            smtp_host,
            smtp_port,
            smtp_username,
            smtp_password,
            mail_from,
            mail_reply_to,
            mail_mode,
            app_frontend_url: frontend_url.trim_end_matches('/').to_string(),
            cors_allowed_origins,
            swagger_enabled,
            legal_terms_version,
            legal_privacy_version,
            reset_token_minutes,
            invite_token_hours,
            access_token_minutes,
        })
    }

    pub fn key(&self, id: &str) -> Option<&[u8; 32]> {
        self.encryption_keys.get(&id.to_ascii_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn b64(bytes: &[u8]) -> String {
        STANDARD.encode(bytes)
    }

    fn base_vars() -> HashMap<String, String> {
        let mut vars = HashMap::new();
        vars.insert("APP_ENV".into(), "dev".into());
        vars.insert(
            "DATABASE_URL".into(),
            "postgres://user:pass@localhost:5432/db?sslmode=require".into(),
        );
        vars.insert("SUPABASE_URL".into(), "https://example.supabase.co".into());
        vars.insert("SUPABASE_SECRET_KEY".into(), "secret".into());
        vars.insert("SUPABASE_BUCKET".into(), "documents".into());
        vars.insert("JWT_SECRET".into(), b64(&[7u8; 32]));
        vars.insert("FILE_ENCRYPTION_ACTIVE_KEY_ID".into(), "k1".into());
        vars.insert("FILE_ENCRYPTION_KEY_K1".into(), b64(&[1u8; 32]));
        vars.insert("APP_FRONTEND_URL".into(), "http://localhost:5173".into());
        vars.insert(
            "APP_CORS_ALLOWED_ORIGINS".into(),
            "http://localhost:5173".into(),
        );
        vars
    }

    #[test]
    fn dev_config_parses_defaults() {
        let vars = base_vars();
        let cfg = Config::from_lookup(&|k| vars.get(k).cloned()).expect("valid config");
        assert!(!cfg.is_prod);
        assert_eq!(cfg.active_key_id, "k1");
        assert_eq!(cfg.key("K1"), Some(&[1u8; 32]));
        assert_eq!(cfg.mail_mode, MailMode::Log);
        assert_eq!(cfg.legal_terms_version, "1.0");
    }

    #[test]
    fn short_jwt_secret_is_rejected() {
        let mut vars = base_vars();
        vars.insert("JWT_SECRET".into(), b64(&[7u8; 16]));
        assert!(matches!(
            Config::from_lookup(&|k| vars.get(k).cloned()),
            Err(ConfigError::Invalid(name, _)) if name == "JWT_SECRET"
        ));
    }

    #[test]
    fn wrong_key_length_is_rejected() {
        let mut vars = base_vars();
        vars.insert("FILE_ENCRYPTION_KEY_K1".into(), b64(&[1u8; 16]));
        assert!(Config::from_lookup(&|k| vars.get(k).cloned()).is_err());
    }

    #[test]
    fn prod_refuses_log_mail_mode() {
        let mut vars = base_vars();
        vars.insert("APP_ENV".into(), "prod".into());
        vars.insert("APP_FRONTEND_URL".into(), "https://infosec.example".into());
        vars.insert(
            "APP_CORS_ALLOWED_ORIGINS".into(),
            "https://infosec.example".into(),
        );
        vars.insert("APP_MAIL_MODE".into(), "log".into());
        assert!(matches!(
            Config::from_lookup(&|k| vars.get(k).cloned()),
            Err(ConfigError::Invalid(name, _)) if name == "APP_MAIL_MODE"
        ));
    }

    #[test]
    fn numeric_options_come_from_the_supplied_lookup() {
        let mut vars = base_vars();
        vars.insert("APP_RESET_TOKEN_MINUTES".into(), "not-a-number".into());
        assert!(matches!(
            Config::from_lookup(&|k| vars.get(k).cloned()),
            Err(ConfigError::Invalid(name, _)) if name == "APP_RESET_TOKEN_MINUTES"
        ));

        let mut vars = base_vars();
        vars.insert("SMTP_PORT".into(), "70000".into());
        assert!(matches!(
            Config::from_lookup(&|k| vars.get(k).cloned()),
            Err(ConfigError::Invalid(name, _)) if name == "SMTP_PORT"
        ));

        let mut vars = base_vars();
        vars.insert("APP_RESET_TOKEN_MINUTES".into(), "45".into());
        vars.insert("APP_ACCESS_TOKEN_MINUTES".into(), "15".into());
        let cfg = Config::from_lookup(&|k| vars.get(k).cloned()).expect("valid config");
        assert_eq!(cfg.reset_token_minutes, 45);
        assert_eq!(cfg.access_token_minutes, 15);
    }

    #[test]
    fn extra_encryption_keys_are_discovered_from_provided_names() {
        let mut vars = base_vars();
        vars.insert("FILE_ENCRYPTION_KEY_K2".into(), b64(&[2u8; 32]));
        vars.insert("FILE_ENCRYPTION_ACTIVE_KEY_ID".into(), "k2".into());
        let names = ["FILE_ENCRYPTION_KEY_K1", "FILE_ENCRYPTION_KEY_K2"];
        let cfg =
            Config::from_lookup_with_names(&|k| vars.get(k).cloned(), names).expect("valid config");
        assert_eq!(cfg.active_key_id, "k2");
        assert_eq!(cfg.key("k1"), Some(&[1u8; 32]));
        assert_eq!(cfg.key("k2"), Some(&[2u8; 32]));
    }

    #[test]
    fn prod_requires_smtp_settings() {
        let mut vars = base_vars();
        vars.insert("APP_ENV".into(), "prod".into());
        vars.insert("APP_FRONTEND_URL".into(), "https://infosec.example".into());
        vars.insert(
            "APP_CORS_ALLOWED_ORIGINS".into(),
            "https://infosec.example".into(),
        );
        vars.insert("APP_MAIL_MODE".into(), "smtp".into());
        assert!(matches!(
            Config::from_lookup(&|k| vars.get(k).cloned()),
            Err(ConfigError::Missing(_))
        ));
    }
}
