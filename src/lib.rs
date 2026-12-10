//! The Expiring certificates and secrets Report (ADR-0072, amendments
//! 2026-11-12 and 2026-12-09; ADR-0034): each certificate a node presents
//! and each secret its configuration names, and when each ends.
//!
//! Data that already exists, read by section 25 itself
//! ([`report::catalog::Data::Read`]). A certificate is each one the node's
//! configuration names to present — `[operate]`'s, `[provision.receive]`'s
//! and `[storage]`'s, the ones its health says the standing of at
//! `<node>/certificate/<use>` — as whoever composes the installation read
//! it ([`Installation::certificates`]): its standing is the capability's,
//! `provision::renewal::Standing`, renewal due from two thirds of its life,
//! in its words. A secret is each one the configuration names — a
//! Location's `secret`, a Party's `send` identity's, `[storage.database]`'s
//! `password` — by its name and never its value: Xmip records no end for a
//! secret, and says so with what sets it again. It reads and changes
//! nothing.

use std::collections::BTreeMap;

use codec::civil::CivilTime;
use configure::{Bound, XmipConfigurationDocument};
use provision::renewal::Standing;
use serde_json::Value;
use xcore::settings::Applies;

use report::catalog::Probe;
use report::finding::{Action, Behind};
use report::quest::{HeldCertificate, Installation, bound};
use report::sheet::{Line, Sheet};

/// The Report's name, as it is listed and opened by.
pub const NAME: &str = "Expiring certificates and secrets";

/// What it covers, in a sentence.
pub const COVERS: &str = "The certificates and secrets each node holds, and when each expires.";

/// What one row is called.
pub const ROW: &str = "certificate or secret";

/// What a row's detail is called: when it ends.
pub const DETAIL: &str = "ends";

/// Its levels, the first first.
const LEVELS: [&str; 3] = [
    "the node, with a tally of its certificates and secrets by when each ends",
    "a row per certificate and per secret: when it ends, and its standing",
    "one in full: where it is named and read, when its renewal is due, and what renews it",
];

/// A certificate ended: the capability's word (`Standing::word`).
const EXPIRED: &str = Standing::between(0, 3, 3).word();

/// A certificate past two thirds of its life.
const DUE: &str = Standing::between(0, 3, 2).word();

/// A certificate before two thirds of its life.
const CURRENT: &str = Standing::between(0, 3, 0).word();

/// A certificate named and not read: no file, or none in it.
const UNREAD: &str = "unread";

/// A secret: Xmip records no end for it.
const NO_END: &str = "no end recorded";

/// Every state, in the order the tally shows them: what needs doing first.
const STATES: [&str; 5] = [EXPIRED, UNREAD, DUE, CURRENT, NO_END];

/// The Expiring certificates and secrets Report, as section 25 reads it.
#[derive(Clone, Copy, Debug, Default)]
pub struct ExpiringReport;

impl Probe for ExpiringReport {
    fn parameter(&self) -> Option<(&str, Vec<&str>)> {
        None
    }

    fn row(&self) -> &str {
        ROW
    }

    fn levels(&self) -> &[&str] {
        &LEVELS
    }

    fn open(
        &self,
        installation: &dyn Installation,
        _: Option<&str>,
        row: Option<&str>,
    ) -> Result<Value, String> {
        let document = installation.configuration();
        let node = &document.service.node_name;
        let certificates = installation.certificates();
        let bound = bound(document)?;
        let named = secrets(document, &bound);
        let mut lines: Vec<Line<'_>> = Vec::with_capacity(certificates.len() + named.len());
        lines.extend(certificates.iter().map(|held| certificate(node, held)));
        lines.extend(
            named
                .into_iter()
                .map(|(name, behind)| secret(node, name, behind)),
        );
        Sheet {
            title: format!("The certificates and secrets node {node} holds").into(),
            row: ROW,
            detail: DETAIL,
            states: &STATES,
            lines,
        }
        .answered(row)
    }
}

/// A certificate's row: named for what it is presented for, borrowing
/// where it is named and read from `held`.
fn certificate<'h>(node: &str, held: &'h HeldCertificate) -> Line<'h> {
    let name = format!("{} certificate", held.presented_for);
    let named = Behind::setting(held.setting.as_str(), held.path.as_str());
    match &held.read {
        Ok(read) => {
            let standing = read.standing;
            let ends = moment(standing.not_after);
            let subject = if read.subject.is_empty() {
                String::new()
            } else {
                format!(" for {}", read.subject)
            };
            let mut says = format!(
                "The certificate node {node} presents for {}{subject}, serial {}, read at {}, \
                 is {}: valid until {ends}, renewal due from {}.",
                held.presented_for,
                read.serial,
                held.path,
                standing.word(),
                moment(standing.renew_at)
            );
            let actions = if standing.due {
                says.push_str(" Its renewal is due.");
                vec![renew(node, held)]
            } else {
                Vec::new()
            };
            Line {
                name: name.into(),
                detail: ends.into(),
                state: standing.word(),
                says: says.into(),
                behind: vec![named],
                actions,
            }
        }
        Err(unread) => Line {
            name: name.into(),
            detail: "not read".into(),
            state: UNREAD,
            says: format!(
                "The certificate node {node} presents for {} is named by {} and did not \
                 read: {unread}.",
                held.presented_for, held.setting
            )
            .into(),
            behind: vec![named],
            actions: vec![Action::configure(
                held.setting.as_str(),
                format!(
                    "Put the certificate where {} names it, {}, or name where it is.",
                    held.setting, held.path
                ),
            )],
        },
    }
}

/// What renews `held`, on `node`: the cluster's authority, by `xmip
/// certificate` (ADR-0034).
fn renew(node: &str, held: &HeldCertificate) -> Action<'static> {
    Action::outside(format!(
        "Renew it from the cluster's authority with xmip certificate: a request made for \
         node {node}, signed by the authority and imported where {} names it, {} \
         (ADR-0034).",
        held.setting, held.path
    ))
}

/// A secret's row, borrowing its name and where it is named.
fn secret<'d>(node: &str, name: &'d str, behind: Vec<Behind<'d>>) -> Line<'d> {
    Line {
        says: format!(
            "Node {node} presents the secret {name}, by its name and never its value. Xmip \
             records no end for a secret: whoever issued it says when it ends."
        )
        .into(),
        actions: vec![Action::outside(format!(
            "Record with whoever issued the secret {name} when it ends, and set it again \
             before then with xmip secret {name} --set."
        ))],
        name: name.into(),
        detail: NO_END.into(),
        state: NO_END,
        behind,
    }
}

/// Every secret the node `document` configures names, once each by its
/// name, in the order first named, with where each is named: each Receive
/// and Send Location's own and those `bound` puts on it, then each Party's
/// `send` identity, then `[storage.database]`'s password. Each is borrowed
/// from `document` or `bound`.
fn secrets<'d>(
    document: &'d XmipConfigurationDocument,
    bound: &'d Bound,
) -> Vec<(&'d str, Vec<Behind<'d>>)> {
    let mut order: Vec<&'d str> = Vec::new();
    let mut named: BTreeMap<&'d str, Vec<Behind<'d>>> = BTreeMap::new();
    let mut name = |secret: &'d str, behind: Behind<'d>| {
        named
            .entry(secret)
            .or_insert_with(|| {
                order.push(secret);
                Vec::new()
            })
            .push(behind);
    };
    let receives = document
        .receive_locations
        .iter()
        .chain(&bound.receive_locations)
        .map(|location| (Applies::Receive, location));
    let sends = document
        .send_locations
        .iter()
        .chain(&bound.send_locations)
        .map(|location| (Applies::Send, location));
    for (side, location) in receives.chain(sends) {
        if let Some(secret) = &location.secret {
            name(secret, Behind::location(side, &location.name));
        }
    }
    for party in &document.parties {
        for identity in &party.identities {
            if let Some(secret) = &identity.secret {
                name(
                    secret,
                    Behind::setting(
                        format!("parties.{}.identities", party.name),
                        secret.as_str(),
                    ),
                );
            }
        }
    }
    if let Some(database) = &document.storage.database {
        name(
            &database.password,
            Behind::setting("storage.database.password", database.password.as_str()),
        );
    }
    order
        .into_iter()
        .map(|secret| (secret, named.remove(secret).unwrap_or_default()))
        .collect()
}

/// `unix` seconds as RFC 3339 writes them, in UTC to the second.
fn moment(unix: i64) -> String {
    CivilTime::from_unix(unix).rfc3339()
}

#[cfg(test)]
mod tests;
