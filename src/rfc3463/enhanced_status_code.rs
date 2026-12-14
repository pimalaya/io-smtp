//! # Enhanced status code
//!
//! The class.subject.detail code of RFC 3463, attached to a reply.

use core::fmt;

use bounded_static_derive::ToStatic;

/// An enhanced status code, class.subject.detail (`2.1.0`, `5.7.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ToStatic)]
pub struct SmtpEnhancedStatusCode {
    /// 2 (success), 4 (temporary failure) or 5 (permanent failure).
    pub class: u8,
    /// From 0 to 999.
    pub subject: u16,
    /// From 0 to 999.
    pub detail: u16,
}

impl SmtpEnhancedStatusCode {
    /// Builds a code, [`None`] when a part is out of range.
    pub fn new(class: u8, subject: u16, detail: u16) -> Option<Self> {
        if matches!(class, 2 | 4 | 5) && subject < 1000 && detail < 1000 {
            Some(Self {
                class,
                subject,
                detail,
            })
        } else {
            None
        }
    }

    /// Whether the class is 2.
    pub fn is_success(&self) -> bool {
        self.class == 2
    }

    /// Whether the class is 4.
    pub fn is_temporary_failure(&self) -> bool {
        self.class == 4
    }

    /// Whether the class is 5.
    pub fn is_permanent_failure(&self) -> bool {
        self.class == 5
    }
}

impl fmt::Display for SmtpEnhancedStatusCode {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}.{}.{}", self.class, self.subject, self.detail)
    }
}

#[cfg(test)]
mod tests {
    use crate::rfc3463::enhanced_status_code::SmtpEnhancedStatusCode;

    /// Enhanced status codes classify by their class digit.
    #[test]
    fn enhanced_status_codes_classify_by_class() {
        let classes = [2, 4, 5].map(|class| {
            let code = SmtpEnhancedStatusCode::new(class, 1, 0).unwrap();
            [
                code.is_success(),
                code.is_temporary_failure(),
                code.is_permanent_failure(),
            ]
        });
        assert_eq!(
            classes,
            [
                [true, false, false],
                [false, true, false],
                [false, false, true]
            ]
        );
    }
}
