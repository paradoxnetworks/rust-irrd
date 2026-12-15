//! Turn raw NRTM operations into store operations, identically for v3 and v4.
use irrd_core::ObjectClass;
use irrd_rpsl::{parse_object, ParseError};
use irrd_storage::{Op, TimedOp};
use std::collections::HashSet;
use std::time::Instant;

pub struct OpContext<'a> {
    pub source: &'a str,
    pub class_filter: Option<&'a HashSet<String>>,
}

fn timed(op: Op, serial: u64, received_at: Instant) -> TimedOp {
    TimedOp { op, serial, received_at }
}

fn filtered(ctx: &OpContext, class: ObjectClass) -> bool {
    ctx.class_filter.is_some_and(|f| !f.contains(class.name()))
}

/// An ADD. Unparseable objects don't stop mirroring (IRRd and the NRTMv4 draft agree: log, continue,
/// a later valid operation repairs the object) but are recorded, never silently dropped.
pub fn add(ctx: &OpContext, text: String, serial: u64, at: Instant) -> Option<TimedOp> {
    let op = match parse_object(&text, None) {
        Ok(p) if p.source.as_deref() != Some(ctx.source) => Op::Reject {
            op: "ADD",
            error: format!("object source {} does not match stream source {}", p.source.unwrap_or_default(), ctx.source),
            text,
        },
        Ok(p) if filtered(ctx, p.class) => Op::Filter { op: "ADD", class: p.class, pk: p.pk },
        Ok(parsed) => Op::Upsert { text, parsed },
        Err(ParseError::UnknownClass(c)) if c.starts_with("*xx") => return None,
        Err(e) => Op::Reject { op: "ADD", error: e.to_string(), text },
    };
    Some(timed(op, serial, at))
}

/// A DEL carrying the object text. `source` may be missing from that text, per IRRd.
pub fn del_text(ctx: &OpContext, text: String, serial: u64, at: Instant) -> Option<TimedOp> {
    let op = match parse_object(&text, Some(ctx.source)) {
        Ok(p) if p.source.as_deref() != Some(ctx.source) => Op::Reject {
            op: "DEL",
            error: format!("object source {} does not match stream source {}", p.source.unwrap_or_default(), ctx.source),
            text,
        },
        Ok(p) if filtered(ctx, p.class) => Op::Filter { op: "DEL", class: p.class, pk: p.pk },
        Ok(p) => Op::Delete { class: p.class, pk: p.pk },
        Err(ParseError::UnknownClass(c)) if c.starts_with("*xx") => return None,
        Err(e) => Op::Reject { op: "DEL", error: e.to_string(), text },
    };
    Some(timed(op, serial, at))
}

/// A DEL by class and key (NRTMv4). The key match is case-insensitive per the draft.
pub fn del_key(ctx: &OpContext, class: &str, pk: &str, serial: u64, at: Instant) -> TimedOp {
    let op = match ObjectClass::from_name(&class.to_lowercase()) {
        Some(c) if filtered(ctx, c) => Op::Filter { op: "DEL", class: c, pk: pk.to_uppercase() },
        Some(c) => Op::Delete { class: c, pk: pk.to_uppercase() },
        None => Op::Reject { op: "DEL", error: format!("unknown object class: {class}"), text: format!("{class}: {pk}") },
    };
    timed(op, serial, at)
}
