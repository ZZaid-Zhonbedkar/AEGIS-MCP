use regex::Regex;
use std::sync::OnceLock;
pub fn high_entropy(bytes: &[u8]) -> bool {
    if bytes.len() < 32 {
        return false;
    }
    let unique = bytes
        .iter()
        .copied()
        .collect::<std::collections::HashSet<_>>()
        .len();
    let printable = bytes.iter().filter(|b| b.is_ascii_graphic()).count();
    unique >= 24 && printable * 100 / bytes.len() > 90
}
pub fn blocked_command(command: &str) -> bool {
    static RX: OnceLock<Regex> = OnceLock::new();
    let rx=RX.get_or_init(|| Regex::new(r"(?i)(/bin/(ba)?sh\s+-i|nc\s+.*-e|:\(\)\s*\{|chmod\s+\+s|sudo\s|curl\s+.*\|\s*(sh|bash)|pip\s+install|npm\s+install)").expect("scanner regex"));
    rx.is_match(command)
}
pub fn sanitize_output(value: &str) -> String {
    static API: OnceLock<Regex> = OnceLock::new();
    static PRIVATE: OnceLock<Regex> = OnceLock::new();
    let api = API.get_or_init(|| {
        Regex::new(r"(?i)(sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})").expect("API key regex")
    });
    let private = PRIVATE.get_or_init(|| {
        Regex::new(r"(?s)-----BEGIN [A-Z ]+ PRIVATE KEY-----.*?-----END [A-Z ]+ PRIVATE KEY-----")
            .expect("private key regex")
    });
    let redacted = api.replace_all(value, "[REDACTED-SECRET]");
    private
        .replace_all(&redacted, "[REDACTED-PRIVATE-KEY]")
        .into_owned()
}
