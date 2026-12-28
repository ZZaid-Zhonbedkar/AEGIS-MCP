use std::sync::{Arc, RwLock};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    SyscallViolation,
    CanaryLeak,
    ManifestMismatch,
    Manual,
}
#[derive(Clone, Debug)]
pub struct RedButton {
    tripped: Arc<RwLock<Option<Trigger>>>,
}
impl Default for RedButton {
    fn default() -> Self {
        Self {
            tripped: Arc::new(RwLock::new(None)),
        }
    }
}
impl RedButton {
    pub fn trigger(&self, why: Trigger) {
        if let Ok(mut state) = self.tripped.write() {
            *state = Some(why);
        }
    }
    pub fn is_tripped(&self) -> bool {
        self.tripped.read().map(|s| s.is_some()).unwrap_or(true)
    }
    pub fn reason(&self) -> Option<Trigger> {
        self.tripped.read().ok().and_then(|s| *s)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn breach_latches() {
        let r = RedButton::default();
        r.trigger(Trigger::CanaryLeak);
        assert!(r.is_tripped());
        assert_eq!(r.reason(), Some(Trigger::CanaryLeak));
    }
}
