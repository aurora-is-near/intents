//! Sandbox tests of the wallet policy extension.
//!
//! A master wallet holds wNEAR. A delegated caller may move it only as far as
//! the policy, set for this caller by the owner of the wallet, allows.

use defuse_sandbox::{
    account::AccountExt,
    extensions::wnear::{WNearDeployerExt, WNearExt},
    kit::{
        AccountId, AccountIdRef, Gas, NearToken, SigningNear,
        protocol::{Action, PublishMode},
        rpc::{FinalExecutionOutcome, Finality},
        standards::FungibleTokenClient,
        transaction::{Final, FunctionCall as CallAction},
    },
    root,
};
use defuse_test_utils::wasms::{WALLET_ED25519_WASM, WALLET_POLICY_WASM, WNEAR_WASM};
use defuse_wallet::{
    NearPromise, RawStateInit, Request, UniversalStateInit, UniversalStateInitV1, WalletOp,
    actions::FunctionCall,
};
use defuse_wallet_ed25519::{WalletEd25519Signer, crypto::ed25519::ed25519_dalek};
use defuse_wallet_policy::State;
use defuse_wallet_sdk::{Wallet, WalletBuilder};
use near_digest::{Digest, sha2::Sha256};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use rstest::{fixture, rstest};
use serde_json::json;

/// One wNEAR, which has 24 decimals.
const WNEAR: u128 = 10u128.pow(24);

const ONE_YOCTO: NearToken = NearToken::from_yoctonear(1);

struct Env {
    /// Funded account that pays for the setup and relays owner's messages.
    root: SigningNear,
    wallet_code: [u8; 32],
    policy_code: [u8; 32],

    /// Master wallet, controlled by the key of its owner.
    master: Wallet,
    /// Policy extension instance of the master wallet.
    extension_id: AccountId,
    extension_init: RawStateInit,

    /// Delegated caller.
    caller: SigningNear,
    /// Token held by the master wallet.
    token: FungibleTokenClient<SigningNear>,
    merchant_id: AccountId,
}

#[fixture]
async fn env(#[future(awt)] root: SigningNear) -> Env {
    for wasm in [&*WALLET_ED25519_WASM, &*WALLET_POLICY_WASM] {
        root.transaction(root.account_id())
            .add_action(Action::publish(wasm.clone(), PublishMode::Immutable))
            .await
            .unwrap()
            .checked()
            .unwrap();
    }
    let wallet_code: [u8; 32] = Sha256::digest(&*WALLET_ED25519_WASM).into();
    let policy_code: [u8; 32] = Sha256::digest(&*WALLET_POLICY_WASM).into();

    let token = root.deploy_wrap_near("wnear", WNEAR_WASM.clone()).await;
    let caller = root
        .create_subaccount("caller", NearToken::from_near(100))
        .await;
    let merchant_id = root
        .create_subaccount("merchant", NearToken::from_near(1))
        .await
        .account_id()
        .clone();

    let master = new_wallet(&root, wallet_code).await;

    // the address of the extension is known before anything is deployed
    let extension_init = extension_init(policy_code, master.real_account_id());
    let extension_id = extension_init.derive_account_id_unchecked();

    // give the master wallet 50 wNEAR
    for account_id in [master.real_account_id(), &merchant_id] {
        token
            .storage_deposit(account_id, NearToken::from_near(1), true)
            .await
            .unwrap()
            .checked()
            .unwrap();
    }
    root.near_deposit(token.contract_id(), NearToken::from_near(100))
        .await
        .unwrap();
    token
        .transfer(master.real_account_id(), 50 * WNEAR, None)
        .await
        .unwrap()
        .checked()
        .unwrap();

    Env {
        root,
        wallet_code,
        policy_code,
        master,
        extension_id,
        extension_init,
        caller,
        token,
        merchant_id,
    }
}

/// Creates a wallet controlled by a fresh key, with some NEAR for deposits.
async fn new_wallet(root: &SigningNear, wallet_code: [u8; 32]) -> Wallet {
    let wallet = WalletBuilder::new()
        .build(
            wallet_code,
            WalletEd25519Signer(ed25519_dalek::SigningKey::generate(&mut UnwrapErr(SysRng))),
        )
        .with_client(root.clone())
        .with_relayer(root.clone());

    root.transaction(&wallet)
        .add_action(Action::transfer(NearToken::from_near(10)))
        .await
        .unwrap()
        .checked()
        .unwrap();
    wallet.initialize().await.unwrap();

    wallet
}

/// Returns the state init of the extension instance that serves given wallet.
fn extension_init(policy_code: [u8; 32], wallet_id: &AccountIdRef) -> RawStateInit {
    UniversalStateInit::V1(
        UniversalStateInitV1::default()
            .with_code(policy_code)
            .with_data(State::new(wallet_id.to_owned()).as_storage()),
    )
    .to_raw()
}

fn set_policy_call(account_id: &AccountIdRef, source: &str) -> FunctionCall {
    FunctionCall::name("p_set_policy")
        .args_json(json!({ "account_id": account_id, "source": source }))
        // stays on the extension to cover the storage of the policy
        .attach_deposit(NearToken::from_millinear(100))
        .gas(Gas::from_tgas(30))
}

fn remove_policy_call(account_id: &AccountIdRef) -> FunctionCall {
    FunctionCall::name("p_remove_policy")
        .args_json(json!({ "account_id": account_id }))
        .gas(Gas::from_tgas(30))
}

fn execute_call(request: &Request, deposit: NearToken) -> FunctionCall {
    FunctionCall::name("p_execute")
        .args_json(json!({ "request": request }))
        .attach_deposit(deposit)
        .gas(Gas::from_tgas(150))
}

#[track_caller]
fn assert_failed(outcome: &FinalExecutionOutcome, expected: &str) {
    let message = outcome
        .failure_message()
        .expect("transaction should have failed");
    assert!(message.contains(expected), "{message}");
}

impl Env {
    fn master_id(&self) -> &AccountId {
        self.master.real_account_id()
    }

    /// Sends a request signed by the owner of the master wallet.
    async fn as_owner(&self, request: impl Into<Request>) -> FinalExecutionOutcome {
        self.send(&self.master, request).await
    }

    /// Sends a request signed by the key of given wallet and waits until all
    /// receipts it has produced are executed.
    async fn send(&self, wallet: &Wallet, request: impl Into<Request>) -> FinalExecutionOutcome {
        let sent = wallet.sign_and_send(request).await.unwrap();

        self.root
            .near()
            .tx_status(&sent.transaction_hash, sent.sender_id)
            .wait_until::<Final>()
            .await
            .unwrap()
    }

    /// In a single request, the owner enables the extension in the wallet,
    /// initializes it and sets the first policy.
    async fn install(&self, account_id: &AccountIdRef, source: &str) {
        self.as_owner(
            Request::new()
                .internal([WalletOp::add_extension(self.extension_id.clone())])
                .external([
                    NearPromise::init(self.extension_init.clone(), NearToken::ZERO)
                        .function_call(set_policy_call(account_id, source)),
                ]),
        )
        .await
        .checked()
        .unwrap();

        assert_eq!(self.wallet_id().await, *self.master_id());
        assert_eq!(
            self.extensions().await,
            core::slice::from_ref(&self.extension_id)
        );
        assert_eq!(self.policy(account_id).await.as_deref(), Some(source));
    }

    /// The owner sets or replaces a policy.
    async fn set_policy(&self, account_id: &AccountIdRef, source: &str) {
        self.as_owner(
            NearPromise::new(self.extension_id.clone())
                .function_call(set_policy_call(account_id, source)),
        )
        .await
        .checked()
        .unwrap();

        assert_eq!(self.policy(account_id).await.as_deref(), Some(source));
    }

    /// The owner removes a policy.
    async fn remove_policy(&self, account_id: &AccountIdRef) {
        self.as_owner(
            NearPromise::new(self.extension_id.clone())
                .function_call(remove_policy_call(account_id)),
        )
        .await
        .checked()
        .unwrap();

        assert_eq!(self.policy(account_id).await, None);
    }

    /// Calls `p_execute(request)` on the extension from given account.
    async fn execute(
        &self,
        caller: &SigningNear,
        request: &Request,
        deposit: NearToken,
    ) -> FinalExecutionOutcome {
        caller
            .transaction(self.extension_id.clone())
            .add_action(
                CallAction::new("p_execute")
                    .args(json!({ "request": request }))
                    .deposit(deposit)
                    .gas(Gas::from_tgas(300)),
            )
            .wait_until::<Final>()
            .await
            .unwrap()
    }

    async fn policy(&self, account_id: &AccountIdRef) -> Option<String> {
        self.root
            .near()
            .view(self.extension_id.clone(), "p_policy")
            .args(json!({ "account_id": account_id }))
            .await
            .unwrap()
    }

    async fn check(&self, account_id: &AccountIdRef, request: &Request) -> bool {
        self.root
            .near()
            .view(self.extension_id.clone(), "p_check")
            .args(json!({ "account_id": account_id, "request": request }))
            .await
            .unwrap()
    }

    async fn wallet_id(&self) -> AccountId {
        self.root
            .near()
            .view(self.extension_id.clone(), "p_wallet_id")
            .await
            .unwrap()
    }

    /// Returns extensions enabled in the master wallet.
    async fn extensions(&self) -> Vec<AccountId> {
        self.root
            .near()
            .view(self.master_id().clone(), "w_extensions")
            .await
            .unwrap()
    }

    async fn near_balance(&self, account_id: &AccountIdRef) -> NearToken {
        self.root
            .near()
            .rpc()
            .view_account(account_id, Finality::Final)
            .await
            .unwrap()
            .amount
    }

    /// Returns `(master, merchant)` balances of the token, in wNEAR.
    async fn token_balances(&self) -> (u128, u128) {
        (
            self.token.balance_of(self.master_id()).await.unwrap() / WNEAR,
            self.token.balance_of(&self.merchant_id).await.unwrap() / WNEAR,
        )
    }

    /// A request to pay given amount of wNEAR to the merchant.
    fn pay(&self, amount: u128) -> Request {
        NearPromise::new(self.token.contract_id().clone())
            .function_call(
                FunctionCall::name("ft_transfer")
                    .args_json(json!({
                        "receiver_id": self.merchant_id,
                        "amount": (amount * WNEAR).to_string(),
                    }))
                    .attach_deposit(ONE_YOCTO)
                    .gas(Gas::from_tgas(15)),
            )
            .into()
    }

    /// A policy that allows payments to the merchant up to `cap` wNEAR each.
    fn cap_policy(&self, cap: u128) -> String {
        format!(
            r#"
            receiver_id == "{token_id}"
                && method == "ft_transfer"
                && args.receiver_id == "{merchant_id}"
                && u128(args.amount) <= u128("{cap}")
            "#,
            token_id = self.token.contract_id(),
            merchant_id = self.merchant_id,
            cap = cap * WNEAR,
        )
    }
}

#[rstest]
#[tokio::test]
async fn allowed_payment_reaches_merchant(#[future(awt)] env: Env) {
    env.install(env.caller.account_id(), &env.cap_policy(2))
        .await;

    let request = env.pay(2);
    assert!(env.check(env.caller.account_id(), &request).await);

    let outcome = env.execute(&env.caller, &request, ONE_YOCTO).await;
    for receipt in &outcome.receipts_outcome {
        println!(
            "{:>64}: {}",
            receipt.outcome.executor_id, receipt.outcome.gas_burnt
        );
    }
    println!("{:>64}: {}", "total", outcome.total_gas_used());
    outcome.checked().unwrap();

    assert_eq!(env.token_balances().await, (48, 2));
}

#[rstest]
#[tokio::test]
async fn payment_over_cap_is_denied(#[future(awt)] env: Env) {
    env.install(env.caller.account_id(), &env.cap_policy(2))
        .await;

    let request = env.pay(3);
    assert!(!env.check(env.caller.account_id(), &request).await);

    let outcome = env.execute(&env.caller, &request, ONE_YOCTO).await;
    assert_failed(&outcome, "policy denied");

    assert_eq!(env.token_balances().await, (50, 0));
}

#[rstest]
#[tokio::test]
async fn caller_needs_policy(#[future(awt)] env: Env) {
    env.install(env.caller.account_id(), &env.cap_policy(2))
        .await;

    // an account that the owner has never given a policy to
    let stranger = env
        .root
        .create_subaccount("stranger", NearToken::from_near(10))
        .await;
    assert!(!env.check(stranger.account_id(), &env.pay(1)).await);
    assert_failed(
        &env.execute(&stranger, &env.pay(1), ONE_YOCTO).await,
        "no policy",
    );

    // an account whose policy the owner has removed
    env.remove_policy(env.caller.account_id()).await;
    assert_failed(
        &env.execute(&env.caller, &env.pay(1), ONE_YOCTO).await,
        "no policy",
    );

    assert_eq!(env.token_balances().await, (50, 0));
}

#[rstest]
#[tokio::test]
async fn only_wallet_changes_policies(#[future(awt)] env: Env) {
    let policy = env.cap_policy(2);
    let caller_id = env.caller.account_id();
    env.install(caller_id, &policy).await;

    for account in [&env.caller, &env.root] {
        for call in [
            CallAction::new("p_set_policy")
                .args(json!({ "account_id": caller_id, "source": "true" })),
            CallAction::new("p_remove_policy").args(json!({ "account_id": caller_id })),
        ] {
            let outcome = account
                .transaction(env.extension_id.clone())
                .add_action(call.gas(Gas::from_tgas(30)))
                .wait_until::<Final>()
                .await
                .unwrap();
            assert_failed(&outcome, "only the wallet can change policies");
        }
    }

    assert_eq!(
        env.policy(caller_id).await.as_deref(),
        Some(policy.as_str())
    );
}

#[rstest]
#[tokio::test]
async fn set_policy_without_source_keeps_policy(#[future(awt)] env: Env) {
    let policy = env.cap_policy(2);
    let caller_id = env.caller.account_id();
    env.install(caller_id, &policy).await;

    // what a client sends if it has lost the source on the way
    for (args, expected) in [
        (
            json!({ "account_id": caller_id }),
            "Failed to deserialize input from JSON",
        ),
        (
            json!({ "account_id": caller_id, "source": null }),
            "Failed to deserialize input from JSON",
        ),
        (
            json!({ "account_id": caller_id, "source": "" }),
            "policy is empty",
        ),
    ] {
        let outcome = env
            .as_owner(
                NearPromise::new(env.extension_id.clone()).function_call(
                    FunctionCall::name("p_set_policy")
                        .args_json(args)
                        .gas(Gas::from_tgas(30)),
                ),
            )
            .await;
        assert!(outcome.receipts_outcome.iter().any(|receipt| {
            receipt.outcome.executor_id == env.extension_id
                && format!("{:?}", receipt.outcome.status).contains(expected)
        }));
    }

    // the policy is neither removed nor replaced
    assert_eq!(
        env.policy(caller_id).await.as_deref(),
        Some(policy.as_str())
    );
    env.execute(&env.caller, &env.pay(1), ONE_YOCTO)
        .await
        .checked()
        .unwrap();
    assert_eq!(env.token_balances().await, (49, 1));
}

#[rstest]
#[tokio::test]
async fn envelope_holds_for_permissive_policy(#[future(awt)] env: Env) {
    // the caller is allowed to do everything that a policy can allow
    env.install(env.caller.account_id(), "true").await;
    let caller_id = env.caller.account_id();

    let set_own_policy = Request::from(
        NearPromise::new(env.extension_id.clone())
            .function_call(set_policy_call(caller_id, "true")),
    );
    let call_wallet = Request::from(
        NearPromise::new(env.master_id().clone()).function_call(
            FunctionCall::name("w_execute_extension")
                .args_json(json!({ "request": Request::new() }))
                .attach_deposit(ONE_YOCTO),
        ),
    );
    let redirect_refunds = Request::from(
        NearPromise::new(env.token.contract_id().clone())
            .refund_to(caller_id.clone())
            .function_call(FunctionCall::name("near_deposit").attach_deposit(ONE_YOCTO)),
    );
    // an instance of the extension for another wallet, i.e. some other account
    let init_account = Request::from(NearPromise::init(
        extension_init(env.policy_code, caller_id),
        NearToken::ZERO,
    ));

    for (request, deposit, expected) in [
        (
            env.pay(1)
                .internal([WalletOp::add_extension(caller_id.clone())]),
            ONE_YOCTO,
            "internal operations are not allowed",
        ),
        (
            env.pay(1).internal([WalletOp::disable_signature()]),
            ONE_YOCTO,
            "internal operations are not allowed",
        ),
        (set_own_policy, NearToken::from_near(1), "are not allowed"),
        (call_wallet, ONE_YOCTO, "are not allowed"),
        (redirect_refunds, ONE_YOCTO, "`refund_to` is not allowed"),
        (init_account, ONE_YOCTO, "unsupported promise action"),
        (env.pay(1), NearToken::ZERO, "insufficient deposit"),
        (Request::new(), ONE_YOCTO, "request has no actions"),
    ] {
        assert!(!env.check(caller_id, &request).await || deposit.is_zero());
        assert_failed(&env.execute(&env.caller, &request, deposit).await, expected);
    }

    // neither the wallet nor the policy has changed
    assert_eq!(
        env.extensions().await,
        ::core::slice::from_ref(&env.extension_id)
    );
    assert_eq!(env.policy(caller_id).await.as_deref(), Some("true"));
    assert_eq!(env.token_balances().await, (50, 0));
}

#[rstest]
#[tokio::test]
async fn owner_keeps_control(#[future(awt)] env: Env) {
    // the policy denies everything
    env.install(env.caller.account_id(), "false").await;
    assert_failed(
        &env.execute(&env.caller, &env.pay(1), ONE_YOCTO).await,
        "policy denied",
    );

    // policies do not apply to the owner
    env.as_owner(env.pay(5)).await.checked().unwrap();
    assert_eq!(env.token_balances().await, (45, 5));

    // and the owner can always replace a policy
    env.set_policy(env.caller.account_id(), &env.cap_policy(2))
        .await;
    env.execute(&env.caller, &env.pay(1), ONE_YOCTO)
        .await
        .checked()
        .unwrap();
    assert_eq!(env.token_balances().await, (44, 6));
}

#[rstest]
#[tokio::test]
async fn deposits_are_funded_by_caller(#[future(awt)] env: Env) {
    env.install(env.caller.account_id(), r#"kind == "transfer""#)
        .await;

    let amount = NearToken::from_near(1);
    let request = Request::from(NearPromise::new(env.merchant_id.clone()).transfer(amount));
    let master_before = env.near_balance(env.master_id()).await;
    let merchant_before = env.near_balance(&env.merchant_id).await;

    // NEAR of the wallet cannot be spent
    assert_failed(
        &env.execute(&env.caller, &request, NearToken::from_millinear(999))
            .await,
        "insufficient deposit",
    );
    assert_eq!(env.near_balance(&env.merchant_id).await, merchant_before);

    // NEAR of the caller passes through the wallet
    env.execute(&env.caller, &request, amount)
        .await
        .checked()
        .unwrap();
    assert_eq!(
        env.near_balance(&env.merchant_id).await,
        merchant_before.saturating_add(amount),
    );
    assert!(env.near_balance(env.master_id()).await >= master_before);
}

#[rstest]
#[tokio::test]
async fn deposit_returns_to_caller_if_wallet_rejects(#[future(awt)] env: Env) {
    env.install(env.caller.account_id(), "true").await;

    // the owner disables the extension in the wallet
    env.as_owner(WalletOp::remove_extension(env.extension_id.clone()))
        .await
        .checked()
        .unwrap();
    assert!(env.extensions().await.is_empty());

    let amount = NearToken::from_near(5);
    let request = Request::from(NearPromise::new(env.merchant_id.clone()).transfer(amount));
    let caller_before = env.near_balance(env.caller.account_id()).await;
    let extension_before = env.near_balance(&env.extension_id).await;
    let merchant_before = env.near_balance(&env.merchant_id).await;

    // the policy allows the request, but the wallet does not accept it
    let outcome = env.execute(&env.caller, &request, amount).await;
    assert!(outcome.receipt_failures().next().is_some() || outcome.is_failure());

    assert_eq!(env.near_balance(&env.merchant_id).await, merchant_before);
    // the caller has paid only for gas, and the extension has kept nothing
    let fees = NearToken::from_millinear(100);
    assert!(env.near_balance(env.caller.account_id()).await > caller_before.saturating_sub(fees));
    assert!(env.near_balance(&env.extension_id).await < extension_before.saturating_add(fees));
}

#[rstest]
#[tokio::test]
async fn linked_wallet_is_a_caller(#[future(awt)] env: Env) {
    // the caller is a wallet contract of its own, as a linked wallet would be
    let linked = new_wallet(&env.root, env.wallet_code).await;
    env.install(linked.real_account_id(), &env.cap_policy(2))
        .await;

    let through_extension = |request: &Request| {
        NearPromise::new(env.extension_id.clone()).function_call(execute_call(request, ONE_YOCTO))
    };

    // linked wallet -> extension -> master wallet -> token
    env.send(&linked, through_extension(&env.pay(2)))
        .await
        .checked()
        .unwrap();
    assert_eq!(env.token_balances().await, (48, 2));

    // a payment over the cap goes no further than the extension
    let outcome = env.send(&linked, through_extension(&env.pay(3))).await;
    assert!(outcome.receipts_outcome.iter().any(|receipt| {
        receipt.outcome.executor_id == env.extension_id
            && format!("{:?}", receipt.outcome.status).contains("policy denied")
    }));
    assert_eq!(env.token_balances().await, (48, 2));
}
