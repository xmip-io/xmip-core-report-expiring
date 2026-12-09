# xmip-core-report-expiring

The Expiring certificates and secrets Report: each certificate a node
presents with its standing, and each secret its configuration names. A
Report of [xmip-core-report](https://github.com/xmip-io/xmip-core-report),
a module of its own as every Report is (ADR-0072, amendment 2026-12-09),
one of Xmip's own, which xmip-core-operate carries into the runtime's list
(`operate::reports`).

## What it reads

A Report of data that already exists, which the runtime reads itself
(ADR-0072, amendment 2026-12-09; ADR-0034; `src/lib.rs`). A row per
certificate the node presents — `[operate]`'s, `[provision.receive]`'s and
`[storage]`'s, the ones its health says the standing of at
`<node>/certificate/<use>` — read by the runtime where its configuration
names it, relative to the node's folder: a node's own file's, or, for a
cluster's file, the node's folder beside it where there is one, and handed
in as `report::HeldCertificate`. Its state is the capability's word,
`provision::renewal::Standing`: *expired*, *renewal due* from two thirds
of its life, or *current*; one that does not read is *unread*, with why
and the setting that names it. Then a row per secret the configuration
names — a Location's `secret`, a Party's `send` identity's,
`[storage.database]`'s `password` — by its name and never its value, *no
end recorded*: Xmip records no end for a secret, and its action says to
record it with whoever issued it and set it again with `xmip secret <name>
--set`. The tally is in that order, what needs doing first. A certificate
due or expired carries the action that renews it: `xmip certificate`, a
request made for the node, signed by the cluster's authority and imported
where the configuration names it.

## Opening it

`xmip report 'Expiring certificates and secrets' --configuration <path>
[--node <node>]` and `Get-XmipReport -Name 'Expiring certificates and
secrets' -Configuration <path>` open it, and so does the Reports view.

## Tests

`src/tests.rs`, over the one installation a test composes
(`report::fixture::Composed`).
