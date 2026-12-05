//! Passive HTTP response security checks for explicitly authorized origins.
//! Sends one bounded HEAD request, does not submit forms or payloads, and never follows redirects.
use crate::audit::{AuditReport, Evidence, Finding, Severity};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const IO_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct HttpResponse {
    pub status_line: String,
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
}
impl HttpResponse {
    fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers.iter().filter(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str()).collect()
    }
    fn has_header(&self, name: &str) -> bool {
        self.headers.iter().any(|(key, _)| key.eq_ignore_ascii_case(name))
    }
}
fn validate_host(host: &str) -> io::Result<()> {
    if host.is_empty() || host.len() > 253 || host.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@' | b':')) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "provide a hostname or IP only, without scheme, path, or port"));
    }
    Ok(())
}
pub(crate) fn inspect_http(host: &str, port: u16) -> io::Result<HttpResponse> {
    validate_host(host)?;
    if port == 0 { return Err(io::Error::new(io::ErrorKind::InvalidInput, "port must be 1..=65535")); }
    let addresses = (host, port).to_socket_addrs()?.collect::<Vec<_>>();
    if addresses.is_empty() { return Err(io::Error::new(io::ErrorKind::NotFound, "hostname resolved to no addresses")); }
    let mut last_error = None;
    for address in addresses {
        let mut stream = match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
            Ok(stream) => stream,
            Err(error) => { last_error = Some(error); continue; }
        };
        stream.set_read_timeout(Some(IO_TIMEOUT))?;
        stream.set_write_timeout(Some(IO_TIMEOUT))?;
        let request = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: INFERNEX/0.1 passive-header-audit\r\nAccept: */*\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes())?;
        let mut bytes = Vec::with_capacity(4096);
        stream.take((MAX_RESPONSE_BYTES + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_RESPONSE_BYTES { return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP response exceeded 64 KiB safety limit")); }
        return parse_response(&bytes);
    }
    Err(last_error.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no resolved address could be reached")))
}
fn parse_response(bytes: &[u8]) -> io::Result<HttpResponse> {
    let text = std::str::from_utf8(bytes).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "HTTP headers are not valid UTF-8/ASCII"))?;
    let boundary = text.find("\r\n\r\n").unwrap_or(text.len());
    if boundary > MAX_HEADER_BYTES { return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP headers exceeded 16 KiB safety limit")); }
    let mut lines = text[..boundary].split("\r\n");
    let status_line = lines.next().unwrap_or_default().trim().to_string();
    let mut parts = status_line.split_whitespace();
    let protocol = parts.next().unwrap_or_default();
    let status_code = parts.next().and_then(|s| s.parse::<u16>().ok()).filter(|c| (100..=599).contains(c))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status line"))?;
    if !protocol.starts_with("HTTP/") { return Err(io::Error::new(io::ErrorKind::InvalidData, "response is not HTTP")); }
    let mut headers = Vec::new();
    for line in lines {
        if line.starts_with(' ') || line.starts_with('\t') { return Err(io::Error::new(io::ErrorKind::InvalidData, "obsolete folded header rejected")); }
        let (name, value) = line.split_once(':').ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP header"))?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_|~".contains(&b)) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP header name"));
        }
        headers.push((name.to_ascii_lowercase(), value.trim().to_string()));
    }
    Ok(HttpResponse { status_line, status_code, headers })
}
pub(crate) fn audit_headers(host: &str, port: u16, response: &HttpResponse) -> Result<AuditReport, crate::audit::FindingError> {
    let target = format!("{host}:{port}");
    let mut report = AuditReport::new("INFERNEX Passive HTTP Header Audit", target.clone())?;
    let checks = [
        ("Content-Security-Policy", "Missing Content-Security-Policy", Severity::Medium, "Define a restrictive Content-Security-Policy appropriate to the application."),
        ("X-Content-Type-Options", "Missing X-Content-Type-Options", Severity::Low, "Set X-Content-Type-Options: nosniff."),
        ("Referrer-Policy", "Missing Referrer-Policy", Severity::Low, "Set a privacy-conscious Referrer-Policy such as strict-origin-when-cross-origin."),
        ("Permissions-Policy", "Missing Permissions-Policy", Severity::Low, "Define a Permissions-Policy that disables browser capabilities the application does not need."),
        ("X-Frame-Options", "Missing X-Frame-Options", Severity::Low, "Use frame-ancestors in Content-Security-Policy; consider X-Frame-Options for legacy clients."),
    ];
    for (header, title, severity, remediation) in checks {
        if !response.has_header(header) {
            report.add(Finding::new(
                format!("HTTP-HEADER-{}", header.to_ascii_uppercase().replace('-', "_")), title, severity, 95,
                target.clone(), format!("The server response did not include the {header} header."),
                vec![Evidence::new("HTTP status", response.status_line.clone())?], remediation,
            )?)?;
        }
    }
    for cookie in response.header_values("set-cookie") {
        let lower = cookie.to_ascii_lowercase();
        let cookie_name = cookie.split(';').next().unwrap_or("cookie").split('=').next().unwrap_or("cookie").trim();
        for (attribute, title, remediation) in [
            ("; secure", "Cookie missing Secure attribute", "Set Secure on cookies that should only be sent over HTTPS."),
            ("; httponly", "Cookie missing HttpOnly attribute", "Set HttpOnly on session cookies that do not require JavaScript access."),
            ("; samesite=", "Cookie missing SameSite attribute", "Set an explicit SameSite policy appropriate to the authentication flow."),
        ] {
            if !lower.contains(attribute) {
                let suffix = attribute.trim_matches(|c: char| !c.is_ascii_alphanumeric()).to_ascii_uppercase();
                let id = format!("HTTP-COOKIE-{}-{suffix}", cookie_name.to_ascii_uppercase().replace(|c: char| !c.is_ascii_alphanumeric(), "_"));
                report.add(Finding::new(
                    id, title, Severity::Medium, 90, target.clone(),
                    format!("A Set-Cookie response for '{cookie_name}' did not include the {} attribute.", attribute.trim()),
                    vec![Evidence::new("Set-Cookie", cookie.to_string())?], remediation,
                )?)?;
            }
        }
    }
    if (300..400).contains(&response.status_code) {
        let location = response.header_values("location").first().copied().unwrap_or("(no Location header)");
        report.add(Finding::new(
            "HTTP-REDIRECT-REVIEW", "HTTP redirect requires manual review", Severity::Informational, 100,
            target, "The endpoint returned a redirect. INFERNEX did not follow it.",
            vec![Evidence::new("Redirect response", format!("{}; Location: {location}", response.status_line))?],
            "Review the redirect destination and ensure it remains within the authorized origin and uses HTTPS where appropriate.",
        )?)?;
    }
    Ok(report)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn parses_status_and_headers_case_insensitively() {
        let response = parse_response(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Test: yes\r\n\r\n").unwrap();
        assert_eq!(response.status_code, 200);
        assert!(response.has_header("x-test"));
    }
    #[test] fn rejects_malformed_and_oversized_headers() {
        assert!(parse_response(b"not-http\r\n\r\n").is_err());
        let oversized = format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEADER_BYTES));
        assert!(parse_response(oversized.as_bytes()).is_err());
    }
    #[test] fn rejects_host_injection_inputs() {
        assert!(validate_host("example.test\r\nX-Evil: yes").is_err());
        assert!(validate_host("https://example.test").is_err());
        assert!(validate_host("example.test").is_ok());
    }
    #[test] fn reports_missing_headers_from_observed_response() {
        let response = parse_response(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n").unwrap();
        let report = audit_headers("example.test", 80, &response).unwrap();
        assert!(report.counts().medium >= 1);
        assert!(report.counts().low >= 1);
    }
}
