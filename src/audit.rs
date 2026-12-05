//! Structured findings and report primitives for native security audits.
//!
//! This module is deliberately independent of scanners. Audit engines should
//! create findings only when they have concrete evidence, then attach source
//! references and remediation guidance. It performs no network or filesystem IO.

use std::collections::BTreeSet;
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Severity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::Informational => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FindingStatus {
    Open,
    Fixed,
    AcceptedRisk,
    FalsePositive,
}

impl FindingStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Fixed => "fixed",
            Self::AcceptedRisk => "accepted-risk",
            Self::FalsePositive => "false-positive",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Evidence {
    pub label: String,
    pub value: String,
}

impl Evidence {
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Result<Self, FindingError> {
        let label = label.into();
        let value = value.into();
        if label.trim().is_empty() {
            return Err(FindingError::EmptyField("evidence label"));
        }
        if value.trim().is_empty() {
            return Err(FindingError::EmptyField("evidence value"));
        }
        Ok(Self { label, value })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    /// Analyst confidence from 0 through 100 inclusive.
    pub confidence: u8,
    pub asset: String,
    pub summary: String,
    pub evidence: Vec<Evidence>,
    pub remediation: String,
    pub references: Vec<String>,
    pub status: FindingStatus,
}

impl Finding {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        severity: Severity,
        confidence: u8,
        asset: impl Into<String>,
        summary: impl Into<String>,
        evidence: Vec<Evidence>,
        remediation: impl Into<String>,
    ) -> Result<Self, FindingError> {
        let id = id.into();
        let title = title.into();
        let asset = asset.into();
        let summary = summary.into();
        let remediation = remediation.into();

        if id.trim().is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) {
            return Err(FindingError::InvalidId);
        }
        for (field, value) in [
            ("title", title.as_str()),
            ("asset", asset.as_str()),
            ("summary", summary.as_str()),
            ("remediation", remediation.as_str()),
        ] {
            if value.trim().is_empty() {
                return Err(FindingError::EmptyField(field));
            }
        }
        if confidence > 100 {
            return Err(FindingError::ConfidenceOutOfRange(confidence));
        }

        Ok(Self {
            id,
            title,
            severity,
            confidence,
            asset,
            summary,
            evidence,
            remediation,
            references: Vec::new(),
            status: FindingStatus::Open,
        })
    }

    pub fn with_reference(mut self, reference: impl Into<String>) -> Result<Self, FindingError> {
        let reference = reference.into();
        if reference.trim().is_empty() {
            return Err(FindingError::EmptyField("reference"));
        }
        if !self.references.contains(&reference) {
            self.references.push(reference);
        }
        Ok(self)
    }

    pub fn with_status(mut self, status: FindingStatus) -> Self {
        self.status = status;
        self
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FindingError {
    InvalidId,
    EmptyField(&'static str),
    ConfidenceOutOfRange(u8),
    DuplicateId(String),
}

impl fmt::Display for FindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidId => f.write_str("finding ID must contain only ASCII letters, digits, '.', '_' or '-'"),
            Self::EmptyField(field) => write!(f, "{field} must not be empty"),
            Self::ConfidenceOutOfRange(value) => write!(f, "confidence {value} is outside the 0..=100 range"),
            Self::DuplicateId(id) => write!(f, "duplicate finding ID: {id}"),
        }
    }
}

impl std::error::Error for FindingError {}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AuditReport {
    pub title: String,
    pub target: String,
    findings: Vec<Finding>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FindingCounts {
    pub total: usize,
    pub open: usize,
    pub fixed: usize,
    pub accepted_risk: usize,
    pub false_positive: usize,
    pub informational: usize,
    pub low: usize,
    pub medium: usize,
    pub high: usize,
    pub critical: usize,
}

impl AuditReport {
    pub fn new(title: impl Into<String>, target: impl Into<String>) -> Result<Self, FindingError> {
        let title = title.into();
        let target = target.into();
        if title.trim().is_empty() {
            return Err(FindingError::EmptyField("report title"));
        }
        if target.trim().is_empty() {
            return Err(FindingError::EmptyField("report target"));
        }
        Ok(Self { title, target, findings: Vec::new() })
    }

    pub fn add(&mut self, finding: Finding) -> Result<(), FindingError> {
        if self.findings.iter().any(|existing| existing.id == finding.id) {
            return Err(FindingError::DuplicateId(finding.id));
        }
        self.findings.push(finding);
        Ok(())
    }

    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    pub fn sorted_findings(&self) -> Vec<&Finding> {
        let mut findings = self.findings.iter().collect::<Vec<_>>();
        findings.sort_by(|left, right| {
            right.severity.rank().cmp(&left.severity.rank())
                .then_with(|| right.confidence.cmp(&left.confidence))
                .then_with(|| left.id.cmp(&right.id))
        });
        findings
    }

    pub fn counts(&self) -> FindingCounts {
        let mut counts = FindingCounts { total: self.findings.len(), ..FindingCounts::default() };
        for finding in &self.findings {
            match finding.status {
                FindingStatus::Open => counts.open += 1,
                FindingStatus::Fixed => counts.fixed += 1,
                FindingStatus::AcceptedRisk => counts.accepted_risk += 1,
                FindingStatus::FalsePositive => counts.false_positive += 1,
            }
            match finding.severity {
                Severity::Informational => counts.informational += 1,
                Severity::Low => counts.low += 1,
                Severity::Medium => counts.medium += 1,
                Severity::High => counts.high += 1,
                Severity::Critical => counts.critical += 1,
            }
        }
        counts
    }

    /// Render a portable Markdown report. User-controlled text is escaped for
    /// table cells and line breaks are normalized to avoid malformed tables.
    pub fn to_markdown(&self) -> String {
        let counts = self.counts();
        let mut output = format!(
            "# {}\n\n**Target:** {}\n\n## Summary\n\n- Total findings: {}\n- Open: {}\n- Fixed: {}\n- Accepted risk: {}\n- False positives: {}\n\n",
            self.title, self.target, counts.total, counts.open, counts.fixed,
            counts.accepted_risk, counts.false_positive
        );
        output.push_str("| Severity | Count |\n|---|---:|\n");
        for (severity, count) in [
            ("Critical", counts.critical),
            ("High", counts.high),
            ("Medium", counts.medium),
            ("Low", counts.low),
            ("Informational", counts.informational),
        ] {
            output.push_str(&format!("| {severity} | {count} |\n"));
        }

        for finding in self.sorted_findings() {
            output.push_str(&format!(
                "\n## {} — {}\n\n- **ID:** {}\n- **Severity:** {}\n- **Confidence:** {}%\n- **Status:** {}\n- **Asset:** {}\n\n{}\n\n### Evidence\n",
                finding.title, finding.id, finding.id, finding.severity,
                finding.confidence, finding.status.as_str(), finding.asset, finding.summary
            ));
            if finding.evidence.is_empty() {
                output.push_str("\n_No evidence entries supplied._\n");
            } else {
                for evidence in &finding.evidence {
                    output.push_str(&format!(
                        "\n- **{}:** {}",
                        markdown_inline(&evidence.label),
                        markdown_inline(&evidence.value)
                    ));
                }
                output.push('\n');
            }
            output.push_str(&format!("\n### Remediation\n\n{}\n", finding.remediation));
            if !finding.references.is_empty() {
                output.push_str("\n### References\n");
                for reference in &finding.references {
                    output.push_str(&format!("\n- {}", markdown_inline(reference)));
                }
                output.push('\n');
            }
        }
        output
    }
}

fn markdown_inline(value: &str) -> String {
    value.replace('|', "\\|").replace('\r', " ").replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_finding(id: &str, severity: Severity) -> Finding {
        Finding::new(
            id,
            "Unprotected service",
            severity,
            90,
            "127.0.0.1:8080",
            "A service exposes a sensitive endpoint.",
            vec![Evidence::new("HTTP status", "200 OK").unwrap()],
            "Restrict access and require authentication.",
        ).unwrap()
    }

    #[test]
    fn report_rejects_duplicate_finding_ids() {
        let mut report = AuditReport::new("Local audit", "localhost").unwrap();
        report.add(sample_finding("WEB-001", Severity::High)).unwrap();
        assert_eq!(
            report.add(sample_finding("WEB-001", Severity::Low)),
            Err(FindingError::DuplicateId("WEB-001".to_string()))
        );
    }

    #[test]
    fn report_counts_status_and_severity_independently() {
        let mut report = AuditReport::new("Local audit", "localhost").unwrap();
        report.add(sample_finding("A-1", Severity::Critical)).unwrap();
        report.add(sample_finding("A-2", Severity::Low).with_status(FindingStatus::Fixed)).unwrap();
        let counts = report.counts();
        assert_eq!(counts.total, 2);
        assert_eq!(counts.open, 1);
        assert_eq!(counts.fixed, 1);
        assert_eq!(counts.critical, 1);
        assert_eq!(counts.low, 1);
    }

    #[test]
    fn sorted_findings_prioritize_severity_then_confidence() {
        let mut report = AuditReport::new("Local audit", "localhost").unwrap();
        report.add(sample_finding("LOW", Severity::Low)).unwrap();
        report.add(sample_finding("CRITICAL", Severity::Critical)).unwrap();
        let sorted = report.sorted_findings();
        assert_eq!(sorted[0].id, "CRITICAL");
        assert_eq!(sorted[1].id, "LOW");
    }

    #[test]
    fn markdown_output_escapes_table_delimiters_and_includes_remediation() {
        let mut report = AuditReport::new("Audit", "localhost").unwrap();
        let finding = Finding::new(
            "WEB-2", "Header review", Severity::Medium, 80, "localhost",
            "Missing header observed.", vec![Evidence::new("Header", "x-frame-options|missing").unwrap()],
            "Set an appropriate X-Frame-Options policy.",
        ).unwrap();
        report.add(finding).unwrap();
        let markdown = report.to_markdown();
        assert!(markdown.contains("x-frame-options\\|missing"));
        assert!(markdown.contains("Set an appropriate X-Frame-Options policy."));
    }

    #[test]
    fn finding_validation_rejects_invalid_ids_and_confidence() {
        assert_eq!(
            Finding::new("bad id", "Title", Severity::Low, 50, "asset", "summary", vec![], "fix"),
            Err(FindingError::InvalidId)
        );
        assert_eq!(
            Finding::new("OK-1", "Title", Severity::Low, 101, "asset", "summary", vec![], "fix"),
            Err(FindingError::ConfidenceOutOfRange(101))
        );
    }
}
