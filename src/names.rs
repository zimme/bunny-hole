//! Shared lowercase DNS label, FQDN, and RFC 1123 Kubernetes name validators.

/// Return `true` when `label` is a valid lowercase DNS label (1..=63 bytes,
/// ASCII lowercase letters, digits, or internal hyphens).
pub fn is_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

/// Return `true` when `name` is a valid lowercase DNS FQDN (2+ labels,
/// at most 253 bytes, and the final label is not all ASCII digits).
pub fn is_fqdn(name: &str) -> bool {
    if name.len() > 253 {
        return false;
    }
    let mut labels = name.split('.');
    let Some(first) = labels.next() else {
        return false;
    };
    let mut last = first;
    let mut count = 1usize;
    if !is_dns_label(first) {
        return false;
    }
    for label in labels {
        if !is_dns_label(label) {
            return false;
        }
        last = label;
        count += 1;
    }
    count >= 2 && !last.bytes().all(|b| b.is_ascii_digit())
}

/// Return `true` when `name` is a valid lowercase RFC 1123 Kubernetes name
/// (1+ dot-separated DNS labels, at most `max_len` bytes).
pub fn is_k8s_subdomain(name: &str, max_len: usize) -> bool {
    !name.is_empty() && name.len() <= max_len && name.split('.').all(is_dns_label)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_labels_fqdns_and_k8s_subdomains() {
        assert!(is_dns_label("api"));
        assert!(is_dns_label("a-1"));
        assert!(!is_dns_label(""));
        assert!(!is_dns_label("-a"));
        assert!(!is_dns_label("a-"));
        assert!(!is_dns_label("API"));

        assert!(is_fqdn("example.com"));
        assert!(is_fqdn("sub.example.com"));
        assert!(!is_fqdn("localhost"));
        assert!(!is_fqdn("127.0.0.1"));
        assert!(!is_fqdn("foo.123"));
        assert!(!is_fqdn(".example.com"));
        assert!(!is_fqdn("example..com"));

        assert!(is_k8s_subdomain("app", 63));
        assert!(is_k8s_subdomain("gateway.example.com", 253));
        assert!(!is_k8s_subdomain("..", 253));
        assert!(!is_k8s_subdomain(".a", 253));
        assert!(!is_k8s_subdomain("a.-b", 253));
        assert!(!is_k8s_subdomain("a-", 63));
    }
}
