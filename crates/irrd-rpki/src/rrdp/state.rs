//! The RRDP session state kept next to a repository's files: rpki-client 9.7's `.state` file (`repo.c`
//! `rrdp_session_parse` and `rrdp_session_save`), in the same format so that `rpki-client` can read a cache
//! we wrote and the other way round.
//!
//! One value per line: the session id, the serial, the time of the last reset (POSIX seconds), the HTTP
//! `Last-Modified` of the notification file or `-`, then one `<serial> <HASH>` line per delta of the
//! notification (at most [`MAX_RRDP_DELTAS`]; the hash is the upper-case hex SHA-256 the notification
//! listed for it).

/// `extern.h` `MAX_RRDP_DELTAS`: deltas kept per repository, and the most deltas applied in one run.
pub const MAX_RRDP_DELTAS: usize = 300;

/// `extern.h` `RRDP_RANDOM_REINIT_MAX` (weeks).
pub const RANDOM_REINIT_MAX_WEEKS: i64 = 12;

/// The name of the state file inside a repository directory (`repo.c` `rrdp_state_filename`).
pub const STATE_FILE: &str = ".state";

/// `struct rrdp_session`, plus `rrdprepo.last_reset`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub session_id: Option<String>,
    /// 0 when there is none (rpki-client's "serial is 0, take the snapshot").
    pub serial: i64,
    pub last_reset: i64,
    pub last_mod: Option<String>,
    /// `"<serial> <HASH>"` lines, in notification order.
    pub deltas: Vec<String>,
}

/// OpenBSD `strtonum(3)` with base 10: `strtoll` semantics (leading white space and one sign are
/// accepted), the whole string must be consumed, and the value must lie in `min..=max`.
pub fn strtonum(s: &str, min: i64, max: i64) -> Option<i64> {
    let t = s.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']);
    let (neg, digits) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v: i128 = 0;
    for b in digits.bytes() {
        v = v * 10 + i128::from(b - b'0');
        if v > i128::from(i64::MAX) + 1 {
            return None;
        }
    }
    let v = if neg { -v } else { v };
    let v = i64::try_from(v).ok()?;
    (min..=max).contains(&v).then_some(v)
}

impl State {
    /// `rrdp_session_parse`'s file reading. `Err` is every case where rpki-client resets the state (and
    /// the reason): a bad serial or reset time, too many deltas.
    pub fn parse(text: &str) -> Result<State, &'static str> {
        let mut st = State::default();
        let mut lines = text.split('\n').collect::<Vec<_>>();
        // getline: a final newline does not start another line.
        if lines.last() == Some(&"") {
            lines.pop();
        }
        for (ln, line) in lines.into_iter().enumerate() {
            match ln {
                0 => st.session_id = Some(line.to_string()),
                1 => st.serial = strtonum(line, 1, i64::MAX).ok_or("state file: bad serial")?,
                2 => st.last_reset = strtonum(line, 1, i64::MAX).ok_or("state file: bad last_reset")?,
                3 => st.last_mod = (line != "-").then(|| line.to_string()),
                _ => {
                    if st.deltas.len() >= MAX_RRDP_DELTAS {
                        return Err("state file: too many deltas");
                    }
                    st.deltas.push(line.to_string());
                }
            }
        }
        Ok(st)
    }

    /// `rrdp_session_save`'s file content.
    pub fn render(&self) -> String {
        let mut s = format!(
            "{}\n{}\n{}\n{}\n",
            self.session_id.as_deref().unwrap_or(""),
            self.serial,
            self.last_reset,
            self.last_mod.as_deref().unwrap_or("-")
        );
        for d in self.deltas.iter().take(MAX_RRDP_DELTAS) {
            s.push_str(d);
            s.push('\n');
        }
        s
    }

    /// `rrdp_session_parse`'s reinitialisation decision (`now <= last_reset`, older than the maximum, or a
    /// random draw that gets likelier with age): `true` when the state must be dropped. `draw(n)` is a
    /// uniform number below `n` (a power of two).
    pub fn needs_reinit(&self, now: i64, draw: impl FnOnce(u32) -> u32) -> bool {
        let weeks = now.saturating_sub(self.last_reset) / (86400 * 7);
        if now <= self.last_reset || weeks > RANDOM_REINIT_MAX_WEEKS {
            return true;
        }
        u64::from(draw(1 << RANDOM_REINIT_MAX_WEEKS)) < (1u64 << weeks)
    }

    /// `rrdp_session_parse`'s `delta_parse`: the serial and hash text of delta line `idx`, `None` where
    /// rpki-client returns 0 (no such line, no space, serial below 1 or not a number).
    pub fn delta(&self, idx: usize) -> Option<(i64, &str)> {
        let line = self.deltas.get(idx)?;
        let sp = line.find(' ')?;
        // strtoll reads the longest numeric prefix; `*ep != ' '` rejects anything else before the space.
        let serial = strtonum(&line[..sp], 1, i64::MAX)?;
        Some((serial, &line[sp + 1..]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strtonum_is_openbsd() {
        assert_eq!(strtonum("5", 1, 10), Some(5));
        assert_eq!(strtonum(" +5", 1, 10), Some(5));
        assert_eq!(strtonum("0", 1, 10), None);
        assert_eq!(strtonum("11", 1, 10), None);
        assert_eq!(strtonum("5x", 1, 10), None);
        assert_eq!(strtonum("", 0, 10), None);
        assert_eq!(strtonum("-", -5, 10), None);
        assert_eq!(strtonum("-3", -5, 10), Some(-3));
        assert_eq!(strtonum("9223372036854775807", 1, i64::MAX), Some(i64::MAX));
        assert_eq!(strtonum("9223372036854775808", 1, i64::MAX), None);
        assert_eq!(strtonum("99999999999999999999999", 1, i64::MAX), None);
    }

    #[test]
    fn state_round_trip_and_format() {
        let st = State {
            session_id: Some("9cc1e4ac-4a22-4f1c-8c4b-1c8fbd0f1c01".into()),
            serial: 42,
            last_reset: 1_700_000_000,
            last_mod: Some("Wed, 03 Dec 2026 10:00:00 GMT".into()),
            deltas: vec!["41 AB".into(), "42 CD".into()],
        };
        let text = st.render();
        assert_eq!(
            text,
            "9cc1e4ac-4a22-4f1c-8c4b-1c8fbd0f1c01\n42\n1700000000\nWed, 03 Dec 2026 10:00:00 GMT\n41 AB\n42 CD\n"
        );
        assert_eq!(State::parse(&text).unwrap(), st);
        let none = State { last_mod: None, deltas: vec![], ..st };
        assert!(none.render().contains("\n-\n"));
        assert_eq!(State::parse(&none.render()).unwrap(), none);
    }

    #[test]
    fn state_parse_resets_where_rpki_client_does() {
        assert!(State::parse("s\n0\n5\n-\n").is_err());
        assert!(State::parse("s\nx\n5\n-\n").is_err());
        assert!(State::parse("s\n1\n0\n-\n").is_err());
        let many = format!("s\n1\n5\n-\n{}", "1 AA\n".repeat(MAX_RRDP_DELTAS + 1));
        assert_eq!(State::parse(&many), Err("state file: too many deltas"));
        let max = format!("s\n1\n5\n-\n{}", "1 AA\n".repeat(MAX_RRDP_DELTAS));
        assert_eq!(State::parse(&max).unwrap().deltas.len(), MAX_RRDP_DELTAS);
        // an empty file is an empty state
        assert_eq!(State::parse("").unwrap(), State::default());
    }

    #[test]
    fn reinit_rules() {
        let st = State { last_reset: 1000, ..State::default() };
        // same second or earlier: reset
        assert!(st.needs_reinit(1000, |_| u32::MAX));
        assert!(st.needs_reinit(999, |_| u32::MAX));
        // a day old (0 weeks): reset only on a draw of 0
        assert!(st.needs_reinit(1000 + 86400, |_| 0));
        assert!(!st.needs_reinit(1000 + 86400, |_| 1));
        // 3 weeks: draws 0..8 reset
        let t = 1000 + 3 * 7 * 86400;
        assert!(st.needs_reinit(t, |_| 7));
        assert!(!st.needs_reinit(t, |_| 8));
        // 12 weeks: every draw below 4096 resets; more than 12 weeks always
        let t = 1000 + 12 * 7 * 86400;
        assert!(st.needs_reinit(t, |n| n - 1));
        assert!(st.needs_reinit(1000 + 13 * 7 * 86400, |_| u32::MAX));
        // the draw is over 1 << 12
        st.needs_reinit(t, |n| {
            assert_eq!(n, 4096);
            0
        });
    }

    #[test]
    fn delta_lines() {
        let st = State { deltas: vec!["7 ABC".into(), "x ABC".into(), "0 ABC".into(), "8".into()], ..State::default() };
        assert_eq!(st.delta(0), Some((7, "ABC")));
        assert_eq!(st.delta(1), None);
        assert_eq!(st.delta(2), None);
        assert_eq!(st.delta(3), None);
        assert_eq!(st.delta(4), None);
    }
}
