//! Deterministic 0-to-100 scorecard calculation.

use serde::{Deserialize, Serialize};

use crate::rules::Finding;

/// Letter grade derived from numeric scorecard value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Grade {
    /// 90 to 100.
    A,
    /// 80 to 89.
    B,
    /// 70 to 79.
    C,
    /// 60 to 69.
    D,
    /// Below 60.
    F,
}

impl std::fmt::Display for Grade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
            Self::D => "D",
            Self::F => "F",
        };
        f.write_str(label)
    }
}

/// Summary scorecard emitted by `pactox check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scorecard {
    /// Numeric score between 0 and 100.
    pub score: u32,
    /// Letter grade mapping.
    pub grade: Grade,
    /// Total number of findings evaluated.
    pub total_findings: usize,
}

/// Computes a deterministic 0-to-100 scorecard from a slice of findings.
#[must_use]
pub fn compute_scorecard(findings: &[Finding]) -> Scorecard {
    let penalty: u32 = findings.iter().map(|f| f.severity.penalty()).sum();
    let score = 100u32.saturating_sub(penalty);
    let grade = match score {
        90..=100 => Grade::A,
        80..=89 => Grade::B,
        70..=79 => Grade::C,
        60..=69 => Grade::D,
        _ => Grade::F,
    };
    Scorecard {
        score,
        grade,
        total_findings: findings.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::find_rule;

    #[test]
    fn clean_findings_score_100_grade_a() {
        let card = compute_scorecard(&[]);
        assert_eq!(card.score, 100);
        assert_eq!(card.grade, Grade::A);
    }

    #[test]
    fn critical_findings_reduce_score() {
        let spec = find_rule("PX-SEC-001").unwrap();
        let findings = vec![
            Finding::from_spec(spec, "tool:a", "m1"),
            Finding::from_spec(spec, "tool:b", "m2"),
        ];
        let card = compute_scorecard(&findings);
        assert_eq!(card.score, 50);
        assert_eq!(card.grade, Grade::F);
    }
}
