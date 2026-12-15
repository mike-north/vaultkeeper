# Formal models for spec 003

Two small TLA+ models that state what a correct keeper does. They belong to
[`../003-layer-split.md`](../003-layer-split.md), section 11.

Each model has one configuration that passes and others that break a single
rule on purpose. A failing configuration is the evidence that the rule matters.

## Run them

Needs Java 11 or later and `tla2tools.jar` from
<https://github.com/tlaplus/tlaplus/releases> (checked with TLC 2.19).

```sh
java -cp tla2tools.jar tlc2.TLC -deadlock -workers 4 \
  -config KeeperLease_ok.cfg KeeperLease.tla
```

`-deadlock` turns off deadlock reporting. The models end in legitimate terminal
states, such as a lease that is used up, which TLC would otherwise report as
deadlocks.

TLC writes a `states/` directory next to the model. Do not commit it.

## Results

| Model | Configuration | Rule changed | Result |
|---|---|---|---|
| KeeperLease | `ok` | none | passes, 662 distinct states |
| KeeperLease | `nonatomic` | check and reserve are two steps | violates `BudgetSafety` |
| KeeperLease | `norecheck` | no recheck before release | violates `NoReleaseAfterEnd` |
| KeeperLease | `refund` | refund after the backend yielded | violates `BudgetSafety` |
| StepUpApproval | `ok` | none | passes, 225 distinct states |
| StepUpApproval | `ok_tampering_relay` | the relay may rewrite what is shown | passes, 1,849 distinct states |
| StepUpApproval | `nobind` | approval not bound to the request digest | violates `WhatYouSeeIsWhatIsDone` |
| StepUpApproval | `nobind_authentic` | no digest binding, authenticated requests | passes, 225 distinct states |
| StepUpApproval | `reuse` | approvals are not single use | violates `NoReplay` |

The three violations in `KeeperLease` are the three rules in spec 003 section
5.2. The two in `StepUpApproval` are A1 and A2 in section 5.4.

## Properties

| Id | Model | Invariant | Meaning |
|---|---|---|---|
| K1 | KeeperLease | `BudgetSafety` | A lease never releases more uses than its limit. |
| K2 | KeeperLease | `NoReleaseAfterEnd` | Nothing is released after a lease is revoked or has expired. |
| K3 | KeeperLease | `NoUseWithoutLease` | A redeem needs a live record. |
| K4 | KeeperLease | `NoReplay` | One reservation releases at most once. |
| A1 | StepUpApproval | `WhatYouSeeIsWhatIsDone` | The operation performed is the one the approver saw. |
| A2 | StepUpApproval | `NoReplay` | One approval authorises one operation. |

## Not modeled

Cryptography, backend behaviour, side channels and liveness. The models assume
that signatures cannot be forged and that a backend reports presence truthfully.
