//! IRRd's plain-text status page (`/v1/status/`, `irrd/server/http/status_generator.py`): a header, a
//! table of object counts per source, and each source's details. Fields this daemon doesn't keep (a
//! local journal, exports, an NRTMv4 server) read "None", as IRRd shows unset ones. Remote serials are
//! the ones seen at the last sync rather than queried live, so the page is cheap to serve.
use crate::Shared;
use irrd_core::rpki::PSEUDO_SOURCE;
use irrd_mirror::NrtmProtocol;
use std::fmt::Write;

/// Python's `str(datetime)` for an aware UTC time: `2026-11-03 11:34:32.722992+00:00`.
fn py_time(ms: u64) -> String {
    let (secs, micros) = ((ms / 1000) as i64, (ms % 1000) * 1000);
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // Civil from days (Howard Hinnant).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + (m <= 2) as i64;
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}.{micros:06}+00:00", rem / 3600, rem % 3600 / 60, rem % 60)
}

fn opt<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map_or("None".into(), |v| v.to_string())
}

fn yes(b: bool) -> &'static str {
    if b {
        "Yes"
    } else {
        "No"
    }
}

/// BeautifulTable as IRRd configures it: a dash rule above and below the header, columns padded by one
/// space and separated by two, the first left-aligned and the rest right-aligned.
fn table(rows: &[[String; 6]]) -> String {
    let mut w = [0usize; 6];
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            w[i] = w[i].max(c.chars().count());
        }
    }
    let line = |r: &[String; 6]| {
        let cells: Vec<String> = r.iter().enumerate().map(|(i, c)| if i == 0 { format!(" {c:<0$} ", w[i]) } else { format!(" {c:>0$} ", w[i]) }).collect();
        cells.join("  ")
    };
    let head = line(&rows[0]);
    let rule = "-".repeat(head.chars().count());
    let mut out = format!("{rule}\n{head}\n{rule}");
    for r in &rows[1..] {
        out.push('\n');
        out.push_str(&line(r));
    }
    out
}

pub async fn page(state: Shared) -> anyhow::Result<String> {
    tokio::task::spawn_blocking(move || render(&state)).await?
}

fn render(s: &Shared) -> anyhow::Result<String> {
    let statuses = s.mirror.all_status()?;
    let rpki = irrd_mirror::rpki::STATUS.lock().clone();
    let (iface, port) = s.cfg.whois_listen.first().and_then(|a| a.rsplit_once(':')).map_or(("::", "43"), |(h, p)| (h.trim_matches(['[', ']']), p));
    // No "irrd" in the version: a proxy in front may rewrite every "IRRD" (case-insensitively) on this page.
    let irrd = s.cfg.status_server_name.as_ref().map_or("IRRD".to_string(), |n| format!("IRRD in {n} running"));
    let mut out = format!("{irrd} version {} (Rust)\nListening on {iface} port {port}\n\n\n", env!("CARGO_PKG_VERSION"));

    let count = |c: &std::collections::BTreeMap<String, u64>, class: &str| c.get(class).copied().unwrap_or(0);
    let mut rows = vec![["source", "total obj", "rt obj", "aut-num obj", "serial", "last export"].map(String::from)];
    let mut totals = [0u64; 3];
    let mut add = |name: &str, counts: &std::collections::BTreeMap<String, u64>, serial: Option<u64>| {
        let t = [counts.values().sum::<u64>(), count(counts, "route"), count(counts, "aut-num")];
        for (a, b) in totals.iter_mut().zip(t) {
            *a += b;
        }
        rows.push([name.into(), t[0].to_string(), t[1].to_string(), t[2].to_string(), opt(serial), String::new()]);
    };
    let mut names: Vec<(String, Option<&irrd_mirror::SourceStatus>)> = statuses.iter().map(|st| (st.name.clone(), Some(st))).collect();
    if rpki.is_some() {
        names.push((PSEUDO_SOURCE.into(), None));
    }
    names.sort_by(|a, b| a.0.cmp(&b.0));
    let rpki_counts = if rpki.is_some() { s.engine.store.source_state(PSEUDO_SOURCE)?.counts } else { Default::default() };
    for (name, st) in &names {
        match st {
            Some(st) => add(name, &st.counts, st.local_serial),
            None => add(name, &rpki_counts, None),
        }
    }
    rows.push(["TOTAL".into(), totals[0].to_string(), totals[1].to_string(), totals[2].to_string(), String::new(), String::new()]);
    out.push_str(&table(&rows));
    out.push_str("\n\n");

    for (name, st) in &names {
        let rpki_on = rpki.is_some() && !s.engine.sources().iter().any(|i| i.name == *name && i.rpki_excluded);
        let scope_on = s.engine.scope_enabled(name);
        let (filter, serial, upstream, last_change, last_error, remote) = match st {
            Some(st) => {
                let c = &st.config;
                let remote = match st.protocol {
                    NrtmProtocol::V4 => format!("NRTMv4 client Update Notification File URL: {}", c.nrtm4_notification_url.as_deref().unwrap_or("")),
                    NrtmProtocol::V3 => format!(
                        "NRTM host: {} port {}\n    Newest journal serial number (last check): {}",
                        c.nrtm_host.as_deref().unwrap_or(""),
                        c.nrtm_port,
                        opt(st.upstream_serial)
                    ),
                    NrtmProtocol::None => "No NRTM configured.".into(),
                };
                (
                    c.object_class_filter.as_ref().map_or("None".into(), |f| f.join(",")),
                    st.local_serial,
                    st.upstream_serial,
                    st.last_success_ms,
                    st.last_error_ms,
                    remote,
                )
            }
            None => ("None".into(), None, None, rpki.as_ref().and_then(|r| r.last_change_ms), rpki.as_ref().and_then(|r| r.last_error_ms), "No NRTM configured.".into()),
        };
        let synced = serial.is_some() && serial == upstream;
        let kept = s.engine.sources().iter().any(|i| i.name == *name && i.keep_journal);
        let journal = if kept { s.engine.store.journal(name, |_, _| None, &mut |_| {})? } else { None };
        let _ = write!(
            out,
            "\nStatus for {name}\n-------------------\nLocal information:\n    Authoritative: No\n    Object class filter: {filter}\n    Oldest serial seen: None\n    \
             Newest serial seen: {}\n    Oldest local journal serial number: {}\n    Newest local journal serial number: {}\n    \
             Last export at serial number: None\n    Newest serial number mirrored: {}\n    Synchronised NRTM serials: {}\n    \
             Last change to RPSL data: {}\n    Local journal kept: {}\n    Last import error occurred at: {}\n    RPKI validation enabled: {}\n    \
             Scope filter enabled: {}\n    Route object preference: None\nRemote information:\n    {remote}\n",
            opt(serial),
            opt(journal.map(|j| j.0)),
            opt(journal.map(|j| j.1)),
            opt(serial),
            yes(synced),
            opt(last_change.map(py_time)),
            yes(kept),
            opt(last_error.map(py_time)),
            yes(rpki_on),
            yes(scope_on),
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_time_and_table_layout() {
        assert_eq!(py_time(1793705672722), "2026-11-03 11:34:32.722000+00:00");
        assert_eq!(py_time(0), "1970-01-01 00:00:00.000000+00:00");
        let rows = [
            ["source", "total obj", "rt obj", "aut-num obj", "serial", "last export"].map(String::from),
            ["AFRINIC", "163094", "124674", "2812", "None", ""].map(String::from),
            ["RADB", "1412049", "1189847", "9757", "1442816", ""].map(String::from),
            ["TOTAL", "5682754", "4048715", "92641", "", ""].map(String::from),
        ];
        // Lines copied from an IRRd 4.4.4 status page.
        let want = [
            "--------------------------------------------------------------------------",
            " source     total obj     rt obj    aut-num obj     serial    last export ",
            "--------------------------------------------------------------------------",
            " AFRINIC       163094     124674           2812       None                ",
            " RADB         1412049    1189847           9757    1442816                ",
            " TOTAL        5682754    4048715          92641                           ",
        ];
        assert_eq!(table(&rows), want.join("\n"));
    }
}
