use crate::error::AppError;

pub fn validate_username(raw: &str) -> Result<String, AppError> {
    let u = raw.trim().to_ascii_lowercase();
    if u.len() < 3 || u.len() > 48 {
        return Err(AppError::Validation(
            "Username must be between 3 and 48 characters.".to_string(),
        ));
    }
    let valid = u
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-' || c == '.');
    if !valid || !u.chars().next().is_some_and(|c| c.is_ascii_alphanumeric()) {
        return Err(AppError::Validation(
            "Username may only contain letters, digits, dots, hyphens, and underscores."
                .to_string(),
        ));
    }
    Ok(u)
}

pub fn validate_email(raw: &str) -> Result<String, AppError> {
    let e = raw.trim().to_ascii_lowercase();
    if e.len() < 5 || e.len() > 254 {
        return Err(AppError::Validation("Invalid email address.".to_string()));
    }
    let Some((local, domain)) = e.split_once('@') else {
        return Err(AppError::Validation("Invalid email address.".to_string()));
    };
    if local.is_empty()
        || domain.is_empty()
        || !domain.contains('.')
        || domain.contains('@')
        || e.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(AppError::Validation("Invalid email address.".to_string()));
    }
    Ok(e)
}

pub fn validate_password(password: &str, min_len: usize) -> Result<(), AppError> {
    if password.len() < min_len {
        return Err(AppError::Validation(format!(
            "Password must be at least {min_len} characters long."
        )));
    }
    if password.len() > 256 {
        return Err(AppError::Validation(
            "Password must not exceed 256 characters.".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_project_slug(raw: &str) -> Result<String, AppError> {
    let s = raw.trim().to_ascii_lowercase();
    if s.len() < 2 || s.len() > 48 {
        return Err(AppError::Validation(
            "Project slug must be between 2 and 48 characters.".to_string(),
        ));
    }
    if s.starts_with('-') || s.ends_with('-') || s.contains("--") {
        return Err(AppError::Validation(
            "Project slug cannot start/end with '-' or contain '--'.".to_string(),
        ));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(AppError::Validation(
            "Project slug may only contain lowercase letters, digits, and hyphens.".to_string(),
        ));
    }
    Ok(s)
}

/// Validates S3 / Garage bucket name rules (DNS-compatible, 3..=63 chars).
pub fn validate_bucket_name(raw: &str) -> Result<String, AppError> {
    let b = raw.trim().to_ascii_lowercase();
    if b.len() < 3 || b.len() > 63 {
        return Err(AppError::Validation(
            "Bucket name must be between 3 and 63 characters.".to_string(),
        ));
    }
    let first = b.chars().next().unwrap_or('-');
    let last = b.chars().last().unwrap_or('-');
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(AppError::Validation(
            "Bucket name must start with a lowercase letter or digit.".to_string(),
        ));
    }
    if !last.is_ascii_lowercase() && !last.is_ascii_digit() {
        return Err(AppError::Validation(
            "Bucket name must end with a lowercase letter or digit.".to_string(),
        ));
    }
    if !b
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
    {
        return Err(AppError::Validation(
            "Bucket name may only contain lowercase letters, digits, hyphens, and dots."
                .to_string(),
        ));
    }
    if b.contains("..") || b.contains(".-") || b.contains("-.") {
        return Err(AppError::Validation(
            "Bucket name cannot contain consecutive dots or dot-hyphen sequences.".to_string(),
        ));
    }
    // Reject IP-address-like names
    if b.parse::<std::net::Ipv4Addr>().is_ok() {
        return Err(AppError::Validation(
            "Bucket name cannot be formatted as an IPv4 address.".to_string(),
        ));
    }
    Ok(b)
}

pub fn validate_display_name(raw: &str, field: &str, max_len: usize) -> Result<String, AppError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(AppError::Validation(format!("{field} cannot be empty.")));
    }
    if s.chars().count() > max_len {
        return Err(AppError::Validation(format!(
            "{field} must not exceed {max_len} characters."
        )));
    }
    if s.chars().any(|c| c.is_control()) {
        return Err(AppError::Validation(format!(
            "{field} contains invalid control characters."
        )));
    }
    Ok(s.to_string())
}

/// Sanitize and validate an S3 object key or prefix, blocking path traversal and control chars.
pub fn validate_object_key(raw: &str, allow_empty: bool) -> Result<String, AppError> {
    let k = raw.trim_start_matches('/');
    if k.is_empty() {
        return if allow_empty {
            Ok(String::new())
        } else {
            Err(AppError::Validation(
                "Object key cannot be empty.".to_string(),
            ))
        };
    }
    if k.len() > 1024 {
        return Err(AppError::Validation(
            "Object key exceeds 1024 characters.".to_string(),
        ));
    }
    if k.chars().any(|c| c.is_control() || c == '\\') {
        return Err(AppError::Validation(
            "Object key contains invalid characters.".to_string(),
        ));
    }
    for segment in k.split('/') {
        if segment == ".." {
            return Err(AppError::Validation(
                "Object key must not contain '..' path segments.".to_string(),
            ));
        }
    }
    Ok(k.to_string())
}

/// Sanitize an uploaded filename (strip directory parts and unsafe chars).
pub fn sanitize_filename(raw: &str) -> Result<String, AppError> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    if base.is_empty() || base == "." || base == ".." {
        return Err(AppError::Validation("Invalid file name.".to_string()));
    }
    if base.chars().any(|c| c.is_control()) || base.len() > 255 {
        return Err(AppError::Validation("Invalid file name.".to_string()));
    }
    Ok(base.to_string())
}

/// Allow only relative in-app redirect paths, rejecting protocol-relative URLs (`//evil.com`).
pub fn safe_redirect_path(raw: Option<&str>) -> String {
    let Some(s) = raw else {
        return "/".to_string();
    };
    let t = s.trim();
    if !t.starts_with('/')
        || t.starts_with("//")
        || t.contains('\\')
        || t.chars().any(|c| c.is_control())
    {
        return "/".to_string();
    }
    t.to_string()
}

pub fn validate_quota_gib(raw: &str) -> Result<i64, AppError> {
    let val: f64 = raw
        .trim()
        .parse()
        .map_err(|_| AppError::Validation("Quota must be a valid number in GiB.".to_string()))?;
    if !val.is_finite() || val < 0.0 || val > 10240.0 {
        return Err(AppError::Validation(
            "Quota must be between 0 and 10,240 GiB.".to_string(),
        ));
    }
    Ok(crate::models::gib_to_bytes(val))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_name_rules() {
        assert!(validate_bucket_name("tarcin-app-assets").is_ok());
        assert!(validate_bucket_name("ab").is_err());
        assert!(validate_bucket_name("-bad").is_err());
        assert!(validate_bucket_name("bad-").is_err());
        assert!(validate_bucket_name("bad..name").is_err());
        assert!(validate_bucket_name("192.168.1.1").is_err());
        assert!(validate_bucket_name("UPPER-OK").unwrap() == "upper-ok");
    }

    #[test]
    fn object_key_blocks_traversal() {
        assert!(validate_object_key("../etc/passwd", false).is_err());
        assert!(validate_object_key("a/b/../c", false).is_err());
        assert!(validate_object_key("a\\b", false).is_err());
        assert_eq!(
            validate_object_key("/uploads/2026/report.pdf", false).unwrap(),
            "uploads/2026/report.pdf"
        );
        assert_eq!(validate_object_key("", true).unwrap(), "");
    }

    #[test]
    fn safe_redirect_blocks_open_redirects() {
        assert_eq!(safe_redirect_path(Some("https://evil.com")), "/");
        assert_eq!(safe_redirect_path(Some("//evil.com/path")), "/");
        assert_eq!(safe_redirect_path(Some("/projects/123")), "/projects/123");
        assert_eq!(safe_redirect_path(Some("/\\evil")), "/");
    }
}
