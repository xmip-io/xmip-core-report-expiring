use serde_json::Value;

use super::*;
use report::fixture::Composed;
use report::quest::ReadCertificate;

/// A Receive Location presenting the secret `in-key`, a Send Location
/// presenting `out-key`, a Party presenting `out-key` too, and the
/// database's password `db`.
const NAMED: &str = r#"
[[parties]]
name = "b"
id = "0199f3a2-5c4e-7b1d-9a3f-2e8c6d4b1a02"
identities = [{ mechanism = "ssh-key", purpose = "send", value = "xmip", secret = "out-key" }]

[[receive_locations]]
name = "in"
address = "https://h/in"
secret = "in-key"

[[send_locations]]
name = "out"
address = "sftp://h/out"
secret = "out-key"

[storage.database]
password = "db"
"#;

/// A certificate presented for `presented_for`, valid from second 0 to
/// second 300, read at `now`.
fn held(presented_for: &str, now: i64) -> HeldCertificate {
    HeldCertificate {
        presented_for: presented_for.to_string(),
        setting: format!("{presented_for}.certificate"),
        path: format!("tls/{presented_for}.pem"),
        read: Ok(ReadCertificate {
            subject: "d.example".to_string(),
            serial: "0a".to_string(),
            standing: Standing::between(0, 300, now),
        }),
    }
}

fn unread() -> HeldCertificate {
    HeldCertificate {
        presented_for: "storage".to_string(),
        setting: "storage.certificate".to_string(),
        path: "tls/storage.pem".to_string(),
        read: Err("tls/storage.pem: no such file".to_string()),
    }
}

fn opened(row: Option<&str>) -> Value {
    let installation = Composed::of(NAMED)
        .holding(held("operate", 100))
        .holding(held("receive", 250))
        .holding(unread());
    ExpiringReport
        .open(&installation, None, row)
        .expect("opens")
}

#[test]
fn each_certificate_then_each_secret_is_a_row_tallied_by_when_it_ends() {
    let answer = opened(None);

    assert_eq!(answer["title"], "The certificates and secrets node d holds");
    assert_eq!(answer["detail"], "ends");
    let tally: Vec<(&str, u64)> = answer["tally"]
        .as_array()
        .expect("a tally")
        .iter()
        .map(|count| {
            (
                count["state"].as_str().expect("a state"),
                count["count"].as_u64().expect("a count"),
            )
        })
        .collect();
    assert_eq!(
        tally,
        [
            ("expired", 0),
            ("unread", 1),
            ("renewal due", 1),
            ("current", 1),
            ("no end recorded", 3),
        ]
    );
    let rows: Vec<(&str, &str, &str)> = answer["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|row| {
            (
                row["name"].as_str().expect("a name"),
                row["detail"].as_str().expect("a detail"),
                row["state"].as_str().expect("a state"),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("operate certificate", "1970-01-01T00:05:00Z", "current"),
            ("receive certificate", "1970-01-01T00:05:00Z", "renewal due"),
            ("storage certificate", "not read", "unread"),
            ("in-key", "no end recorded", "no end recorded"),
            ("out-key", "no end recorded", "no end recorded"),
            ("db", "no end recorded", "no end recorded"),
        ]
    );
}

#[test]
fn a_certificate_whose_renewal_is_due_says_when_and_what_renews_it() {
    let full = &opened(Some("receive certificate"))["full"];

    let says = full["says"].as_str().expect("says");
    assert!(
        says.contains("renewal due from 1970-01-01T00:03:20Z"),
        "{says}"
    );
    assert!(says.contains("serial 0a"), "{says}");
    assert_eq!(full["behind"][0]["key"], "receive.certificate");
    assert_eq!(full["behind"][0]["value"], "tls/receive.pem");
    assert_eq!(full["actions"][0]["kind"], "outside");
    assert!(
        full["actions"][0]["says"]
            .as_str()
            .expect("says")
            .contains("xmip certificate"),
    );
}

#[test]
fn a_current_certificate_carries_no_action() {
    let full = &opened(Some("operate certificate"))["full"];

    assert_eq!(full["state"], "current");
    assert_eq!(full["actions"], Value::Array(Vec::new()));
}

#[test]
fn a_certificate_that_did_not_read_says_why_and_where_to_put_it() {
    let full = &opened(Some("storage certificate"))["full"];

    let says = full["says"].as_str().expect("says");
    assert!(says.contains("tls/storage.pem: no such file"), "{says}");
    assert_eq!(full["actions"][0]["kind"], "configure");
    assert_eq!(full["actions"][0]["setting"], "storage.certificate");
}

#[test]
fn a_secret_named_twice_is_one_row_behind_both_and_never_its_value() {
    let full = &opened(Some("out-key"))["full"];

    let behind: Vec<&str> = full["behind"]
        .as_array()
        .expect("behind")
        .iter()
        .map(|behind| behind["kind"].as_str().expect("a kind"))
        .collect();
    assert_eq!(behind, ["location", "setting"]);
    assert_eq!(full["behind"][1]["key"], "parties.b.identities");
    assert!(
        full["actions"][0]["says"]
            .as_str()
            .expect("says")
            .contains("xmip secret out-key --set"),
    );
}

#[test]
fn an_ended_certificate_is_tallied_expired() {
    let installation = Composed::of("").holding(held("operate", 300));

    let answer = ExpiringReport
        .open(&installation, None, None)
        .expect("opens");

    assert_eq!(answer["rows"][0]["state"], "expired");
    assert_eq!(answer["tally"][0]["count"], 1);
}

#[test]
fn its_states_are_the_capabilitys_words_for_a_certificate() {
    assert_eq!(
        [EXPIRED, DUE, CURRENT],
        ["expired", "renewal due", "current"]
    );
}
