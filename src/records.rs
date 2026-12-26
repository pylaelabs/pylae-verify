//! Which records accompany each allowed action — spec §10, "The records beside
//! an allowed action".
//!
//! This checks nothing. It reads the rows as they stand and groups the allowed
//! actions by the records the bundle holds for each. No verdict depends on it,
//! and it is worth no more than the level that read the rows.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

use serde_json::Value;

use crate::bundle::{Bundle, EventRow};
use crate::verify::{format_runs, header_out_of_domain, in_domain};

const NOT_SENT_EVENT: &str = "proxy.action_not_sent";
const INDETERMINATE_EVENT: &str = "proxy.upstream_delivery_indeterminate";
const NOT_SEALED_EVENT: &str = "proxy.response_leaf_withheld";

/// How many records of each kind accompany one action.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Records {
    /// Its response leaf, which does not say who answered.
    pub responses: usize,
    pub indeterminate: usize,
    /// `proxy.response_leaf_withheld`: what was withheld is the leaf.
    pub not_sealed: usize,
    pub not_sent: usize,
}

impl Records {
    /// The kinds in the order the report names them.
    fn counts(&self) -> [usize; 4] {
        [
            self.responses,
            self.indeterminate,
            self.not_sealed,
            self.not_sent,
        ]
    }

    #[must_use]
    pub fn total(&self) -> usize {
        self.counts().iter().sum()
    }

    /// An uncertain delivery and a request not sent: no producer writes both
    /// of one action (spec §9.3).
    #[must_use]
    pub fn contradict(&self) -> bool {
        self.indeterminate > 0 && self.not_sent > 0
    }
}

impl Ord for Records {
    /// The order of the two lists of records, each written out in the order of
    /// the kinds and compared record by record.
    fn cmp(&self, other: &Self) -> Ordering {
        let (mine, theirs) = (self.counts(), other.counts());
        let Some(kind) = (0..mine.len()).find(|k| mine[*k] != theirs[*k]) else {
            return Ordering::Equal;
        };
        // Where the shorter run of this kind ends, its list ends too, and goes
        // first, or goes on with a later kind, and goes after.
        let (fewer, order) = if mine[kind] < theirs[kind] {
            (mine, Ordering::Less)
        } else {
            (theirs, Ordering::Greater)
        };
        if fewer[kind + 1..].iter().all(|n| *n == 0) {
            order
        } else {
            order.reverse()
        }
    }
}

impl PartialOrd for Records {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The allowed actions of a bundle whose leaf is in a slot of the domain.
#[derive(Debug, Default)]
pub struct AllowedActions {
    /// Those in the range of a sealed block, by the records that accompany
    /// them: the slot of each, ascending.
    pub sealed: BTreeMap<Records, Vec<i64>>,
    /// How many are in no block, and the lowest and the highest slot of them.
    pub outside: usize,
    pub outside_slots: Option<(i64, i64)>,
}

impl AllowedActions {
    /// How many are in a block.
    #[must_use]
    pub fn counted(&self) -> usize {
        self.sealed.values().map(Vec::len).sum()
    }
}

/// The events that name an action, by what they name it with.
#[derive(Default)]
struct Named<'b> {
    /// By slot and row id, both.
    by_row: HashMap<(i64, &'b str), Records>,
    /// `proxy.response_leaf_withheld` carries no row id: by slot alone.
    not_sealed: HashMap<i64, usize>,
    /// The uncertain deliveries that carry no slot, as producers up to product
    /// version 0.2.6 wrote them: by row id alone.
    indeterminate_by_id: HashMap<&'b str, usize>,
}

impl<'b> Named<'b> {
    fn read(events: &'b [EventRow]) -> Self {
        let mut named = Self::default();
        for e in events.iter().filter(|e| in_domain(e.chain_version)) {
            let position = e.details.get("action_chain_version");
            // A slot is an integer token: `5.0` is none.
            let slot = position.and_then(Value::as_i64);
            let id = e.details.get("action_id").and_then(Value::as_str);
            match (e.event_type.as_str(), slot, id) {
                (NOT_SENT_EVENT, Some(slot), Some(id)) => {
                    named.by_row.entry((slot, id)).or_default().not_sent += 1;
                }
                (INDETERMINATE_EVENT, Some(slot), Some(id)) => {
                    named.by_row.entry((slot, id)).or_default().indeterminate += 1;
                }
                (INDETERMINATE_EVENT, None, Some(id)) if position.is_none_or(Value::is_null) => {
                    *named.indeterminate_by_id.entry(id).or_default() += 1;
                }
                (NOT_SEALED_EVENT, Some(slot), _) => {
                    *named.not_sealed.entry(slot).or_default() += 1;
                }
                _ => {}
            }
        }
        named
    }

    /// The events that name the action at `slot` in the row `id`.
    fn of(&self, slot: i64, id: &str) -> Records {
        let mut records = self.by_row.get(&(slot, id)).copied().unwrap_or_default();
        records.not_sealed += self.not_sealed.get(&slot).copied().unwrap_or_default();
        records.indeterminate += self
            .indeterminate_by_id
            .get(id)
            .copied()
            .unwrap_or_default();
        records
    }
}

/// Groups the allowed actions of `b` by the records that accompany them.
///
/// It reads the rows, not one leaf per slot: two leaves in one slot are two.
/// The events are read once and each action looks its own up, so rows and
/// events that name one slot cost their sum, not their product.
#[must_use]
pub fn beside_allowed_actions(b: &Bundle) -> AllowedActions {
    let named = Named::read(&b.events);
    let sealed = sealed_ranges(b);
    let mut found = AllowedActions::default();
    for a in b.actions.iter().filter(|a| a.decision == "allow") {
        let Some(slot) = a.chain_version.filter(|slot| in_domain(*slot)) else {
            continue;
        };
        let before = sealed.partition_point(|(first, _)| *first <= slot);
        if before == 0 || sealed[before - 1].1 < slot {
            found.outside += 1;
            let (first, last) = found.outside_slots.unwrap_or((slot, slot));
            found.outside_slots = Some((first.min(slot), last.max(slot)));
            continue;
        }
        let mut records = named.of(slot, &a.id);
        records.responses = usize::from(a.response_chain_version.is_some_and(in_domain));
        found.sealed.entry(records).or_default().push(slot);
    }
    for slots in found.sealed.values_mut() {
        slots.sort_unstable();
    }
    found
}

/// The ranges of the blocks whose header is in the domain, joined where they
/// overlap, ascending.
fn sealed_ranges(b: &Bundle) -> Vec<(i64, i64)> {
    let mut ranges: Vec<(i64, i64)> = b
        .blocks
        .iter()
        .filter(|bl| !header_out_of_domain(bl))
        .map(|bl| (bl.first_chain_version, bl.last_chain_version))
        .collect();
    ranges.sort_unstable();
    ranges.dedup_by(|next, kept| {
        let joined = next.0 <= kept.1;
        if joined {
            kept.1 = kept.1.max(next.1);
        }
        joined
    });
    ranges
}

/// `slot 9`, or `slots 3–5, 9`, of ascending slots: a slot two leaves hold is
/// named once.
#[must_use]
pub fn named_slots(slots: &[i64]) -> String {
    let mut runs: Vec<(i64, i64)> = Vec::new();
    for &slot in slots {
        match runs.last_mut() {
            Some((_, last)) if slot - *last <= 1 => *last = slot,
            _ => runs.push((slot, slot)),
        }
    }
    let one = matches!(runs.as_slice(), [(first, last)] if first == last);
    let word = if one { "slot" } else { "slots" };
    format!("{word} {}", format_runs(&runs))
}

/// `response leaf + not-sent event`: the records by name, in the order of the
/// kinds. One held twice is written twice, and one held more times, once with
/// how many, so the text does not grow with them.
#[must_use]
pub fn named_records(records: &Records) -> String {
    let kinds = [
        "response leaf",
        "indeterminate-delivery event",
        "response-not-sealed event",
        "not-sent event",
    ];
    let mut names: Vec<String> = Vec::new();
    for (name, times) in kinds.into_iter().zip(records.counts()) {
        if times > 2 {
            names.push(format!("{name} × {times}"));
        } else {
            names.extend(std::iter::repeat_n(name.to_string(), times));
        }
    }
    names.join(" + ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The order is the one of the lists written out, for every pair of
    /// combinations of up to three records of each kind.
    #[test]
    fn combinations_sort_as_their_lists_do() {
        let all: Vec<Records> = (0..256usize)
            .map(|n| Records {
                responses: n % 4,
                indeterminate: n / 4 % 4,
                not_sealed: n / 16 % 4,
                not_sent: n / 64,
            })
            .collect();
        let list = |r: &Records| -> Vec<usize> {
            let counts = r.counts();
            (0..4)
                .flat_map(|kind| std::iter::repeat_n(kind, counts[kind]))
                .collect()
        };
        for a in &all {
            for b in &all {
                assert_eq!(a.cmp(b), list(a).cmp(&list(b)), "{a:?} and {b:?}");
            }
        }
    }

    /// A slot without a row id names an action only in the event that never
    /// carries one: in the others, which row it speaks of is not said.
    #[test]
    fn a_slot_without_a_row_id_names_only_a_response_not_sealed() {
        let events: Vec<EventRow> = [NOT_SENT_EVENT, INDETERMINATE_EVENT, NOT_SEALED_EVENT]
            .into_iter()
            .zip(2..)
            .map(|(event_type, slot)| EventRow {
                id: format!("event-{slot}"),
                event_type: event_type.to_string(),
                timestamp: "2026-01-01T00:00:00Z".to_string(),
                details: serde_json::json!({ "action_chain_version": 1, "action_id": null }),
                chain_version: slot,
                chain_hash: None,
                event_uid: None,
                signature: None,
            })
            .collect();
        let only = Records {
            not_sealed: 1,
            ..Records::default()
        };
        assert_eq!(Named::read(&events).of(1, "row"), only);
    }

    #[test]
    fn a_record_held_many_times_is_named_once() {
        let records = Records {
            responses: 1,
            indeterminate: 2,
            not_sealed: 4_000,
            not_sent: 0,
        };
        assert_eq!(
            named_records(&records),
            "response leaf + indeterminate-delivery event + indeterminate-delivery event + \
             response-not-sealed event × 4000"
        );
    }

    #[test]
    fn slots_print_as_runs_and_a_shared_slot_once() {
        assert_eq!(named_slots(&[9]), "slot 9");
        assert_eq!(named_slots(&[9, 9]), "slot 9");
        assert_eq!(named_slots(&[3, 4, 4, 5, 9]), "slots 3–5, 9");
    }
}
