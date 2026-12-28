//! Keeps a program from filling the log with violations.

use std::collections::HashMap;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(10);
/// How often the same violation is shown in one window.
const REPEATS: u32 = 5;

/// Lets through a number of lines per window, and counts the rest.
pub struct LogLimit {
    /// Lines per window, or 0 for no limit.
    limit: u32,
    /// Starts with the first violation, so a quiet program needs no work.
    started: Option<Instant>,
    shown: u32,
    /// Times shown and hidden. Only has violations that were shown, so the
    /// limit also applies to its size.
    seen: HashMap<String, (u32, u64)>,
    others: u64,
}

impl LogLimit {
    pub fn new(limit: u32) -> Self {
        Self { limit, started: None, shown: 0, seen: HashMap::new(), others: 0 }
    }

    /// Whether to show this violation. `what` leaves out which process it was.
    pub fn allows(&mut self, what: &str, now: Instant) -> bool {
        if self.limit == 0 {
            return true;
        }
        self.started.get_or_insert(now);
        let full = self.shown >= self.limit;
        match self.seen.get_mut(what) {
            Some((shown, _)) if *shown < REPEATS && !full => *shown += 1,
            Some((_, hidden)) => {
                *hidden += 1;
                return false;
            }
            None if full => {
                self.others += 1;
                return false;
            }
            None => {
                self.seen.insert(what.to_string(), (1, 0));
            }
        }
        self.shown += 1;
        true
    }

    /// What was left out, once the window has ended or if `force` is set.
    pub fn summary(&mut self, now: Instant, force: bool) -> Vec<String> {
        let ended = self.started.is_some_and(|start| now.duration_since(start) >= WINDOW);
        if !ended && !force {
            return Vec::new();
        }
        let mut hidden: Vec<(String, u64)> = self
            .seen
            .drain()
            .filter(|(_, (_, hidden))| *hidden > 0)
            .map(|(what, (_, hidden))| (what, hidden))
            .collect();
        hidden.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let mut lines: Vec<String> =
            hidden.iter().map(|(what, count)| format!("{what}: {count} more times")).collect();
        if self.others > 0 {
            lines.push(format!("{} other violations were not shown", self.others));
        }
        (self.started, self.shown, self.others) = (None, 0, 0);
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeats_and_floods_are_counted() {
        let now = Instant::now();
        let mut limit = LogLimit::new(8);
        let shown = |limit: &mut LogLimit, what: &str, times: usize| {
            (0..times).filter(|_| limit.allows(what, now)).count()
        };
        assert_eq!(shown(&mut limit, "a", 100), 5);
        assert_eq!(shown(&mut limit, "b", 2), 2);
        let new = (0..50).filter(|i| limit.allows(&format!("c{i}"), now)).count();
        assert_eq!(new, 1);
        assert_eq!(shown(&mut limit, "b", 1), 0);

        assert!(limit.summary(now + WINDOW / 2, false).is_empty());
        let summary = limit.summary(now + WINDOW, false);
        assert_eq!(
            summary,
            ["a: 95 more times", "b: 1 more times", "49 other violations were not shown"]
        );
        // The next window starts from zero.
        assert_eq!(shown(&mut limit, "a", 6), 5);
        assert_eq!(limit.summary(now, true), ["a: 1 more times"]);
        assert!(limit.summary(now, true).is_empty());

        assert_eq!(shown(&mut LogLimit::new(0), "a", 1000), 1000);
    }
}
