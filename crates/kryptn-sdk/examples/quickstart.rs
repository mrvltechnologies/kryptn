//! Minimal KRYPTN integration: a resource that enforces delegated, intent-bound,
//! multi-approver authority with replay and budget protection.
//!
//! Run: `cargo run --locked -p kryptn-sdk --example quickstart`
//!
//! Synthetic keys only. `from_synthetic_seed` is deterministic and must never be
//! used for real assets. Experimental software; no production or security claim.

use kryptn_sdk::{AnchorBuilder, CapabilityBuilder, Chain, Keypair, Reject, RequestBuilder, ResourceBuilder};

fn main() {
    // 1. Keys: an issuing root, a freshness anchor, a delegator, an agent and two approvers.
    let root = Keypair::from_synthetic_seed("quickstart-root");
    let anchor_key = Keypair::from_synthetic_seed("quickstart-anchor");
    let alice = Keypair::from_synthetic_seed("quickstart-alice");
    let agent = Keypair::from_synthetic_seed("quickstart-agent");
    let approver_a = Keypair::from_synthetic_seed("quickstart-approver-a");
    let approver_b = Keypair::from_synthetic_seed("quickstart-approver-b");

    // 2. The resource (the enforcement point) pins the root and anchor keys and requires
    //    two approvals from independent registry domains for "pay".
    let resource = ResourceBuilder::new("payments-example", &root.public(), &anchor_key.public())
        .require_approval_for(&["pay"])
        .witness(&approver_a.public(), "domain-a")
        .witness(&approver_b.public(), "domain-b")
        .quorum_domains(2)
        .build();

    // 3. Delegation: root grants alice 100 units; alice attenuates to the agent (25 units, narrower prefix).
    let to_alice = CapabilityBuilder::for_subject(&alice.public())
        .ops(&["pay"]).prefix("acct/").budget(100).expires_at(1_000)
        .issue_root(&root).expect("root issuance");
    let to_agent = CapabilityBuilder::for_subject(&agent.public())
        .ops(&["pay"]).prefix("acct/7/").budget(25).expires_at(500)
        .attenuate(&alice, &to_alice).expect("attenuation");
    let chain = Chain::new(to_alice.clone()).then(to_agent.clone());

    // Widening authority during delegation is refused when the capability is built.
    let widened = CapabilityBuilder::for_subject(&agent.public())
        .ops(&["pay"]).prefix("acct/7/").budget(500).expires_at(500)
        .attenuate(&alice, &to_alice);
    assert!(widened.is_err(), "budget widening must be refused");

    // 4. Freshness anchor: signed revocation/epoch state the resource checks on every request.
    let anchor = AnchorBuilder::new(&anchor_key, 1, 40).actor(&alice.public(), 0).actor(&agent.public(), 0).sign();

    // 5. An intent-bound request approved by both domains is authorised.
    let pay = RequestBuilder::to("payments-example").op("pay").resource("acct/7/invoice-1").amount(10).nonce(1)
        .approved_by(&approver_a).approved_by(&approver_b).sign(&agent);
    let receipt = resource.authorize(&pay, &chain, 50, &anchor);
    assert!(receipt.is_ok(), "approved request: {receipt:?}");
    println!("authorised: pay 10 on acct/7/invoice-1");

    // 6. The same signed request cannot be replayed.
    assert_eq!(resource.authorize(&pay, &chain, 51, &anchor).err(), Some(Reject::Replay));
    println!("refused:    replay of the same request");

    // 7. Spending beyond the delegated budget is refused (10 spent, 25 delegated).
    let too_much = RequestBuilder::to("payments-example").op("pay").resource("acct/7/invoice-2").amount(20).nonce(2)
        .approved_by(&approver_a).approved_by(&approver_b).sign(&agent);
    assert_eq!(resource.authorize(&too_much, &chain, 52, &anchor).err(), Some(Reject::BudgetExceeded));
    println!("refused:    amount exceeding the remaining delegated budget");

    // 8. A single approval does not meet the two-domain quorum.
    let one_approval = RequestBuilder::to("payments-example").op("pay").resource("acct/7/invoice-3").amount(1).nonce(3)
        .approved_by(&approver_a).sign(&agent);
    assert_eq!(resource.authorize(&one_approval, &chain, 53, &anchor).err(), Some(Reject::ApprovalQuorumNotMet));
    println!("refused:    approval quorum not met");

    assert_eq!(resource.spent(&to_agent), 10);
    println!("spent on the agent's capability: 10 of 25");
}
