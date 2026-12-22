//! Policy extension contract.
//!
//! It stores one policy per caller and forwards to the wallet only those
//! requests that the policy of their caller allows.

use defuse_wallet::{AccountId, AccountIdRef, NearToken, Request, contract::ext_wallet};
use near_sdk::{FunctionError, PanicOnDefault, Promise, env, ext_contract, near};

use crate::{Context, Error, Result, STATE_KEY, State, check_envelope, evaluate, validate};

/// Storage prefix of policies, followed by the account id of a caller.
const POLICY_PREFIX: u8 = b'p';

const NANOS_PER_SEC: u64 = 1_000_000_000;

/// Interface of the policy extension.
///
/// [`ext_policy`] provides a typed API to construct cross-contract calls
/// (i.e. promises) to policy extensions.
#[ext_contract(ext_policy)]
pub trait PolicyExtension {
    /// Execute `request` on behalf of the wallet, provided the policy of the
    /// [predecessor](env::predecessor_account_id) allows each of its actions.
    ///
    /// MUST be `#[payable]`. The attached deposit MUST be non-zero and cover
    /// all deposits of the request. It is forwarded to the wallet in full.
    ///
    /// MUST panic in following cases:
    /// * the predecessor has no policy
    /// * `request` is not the one that a delegated caller is allowed to send,
    ///   see [`check_envelope()`]
    /// * the policy does not return `true` for every action of `request`
    fn p_execute(&mut self, request: Request) -> Promise;

    /// Set or replace the policy of `account_id`.
    ///
    /// SHOULD be `#[payable]` to accept deposits for storage staking.
    ///
    /// MUST panic in following cases:
    /// * [`env::predecessor_account_id()`] is not the wallet
    /// * `source` is missing, `null`, empty or otherwise not a valid policy,
    ///   see [`validate()`]
    fn p_set_policy(&mut self, account_id: AccountId, source: String);

    /// Remove the policy of `account_id`.
    ///
    /// Removal is a method of its own, so that a call to `p_set_policy` that
    /// has lost its `source` on the client side fails instead of removing
    /// the policy.
    ///
    /// MUST panic in following cases:
    /// * [`env::predecessor_account_id()`] is not the wallet
    /// * `account_id` has no policy
    fn p_remove_policy(&mut self, account_id: AccountId);

    /// Returns the policy of `account_id` exactly as it was set, if any.
    fn p_policy(&self, account_id: AccountId) -> Option<String>;

    /// Returns the wallet this extension serves.
    fn p_wallet_id(&self) -> AccountId;

    /// Returns whether `p_execute(request)` would currently be allowed, if
    /// called by `account_id` with a sufficient deposit.
    fn p_check(&self, account_id: AccountId, request: Request) -> bool;
}

/// Policy extension contract.
#[near(
    contract_state(key = STATE_KEY),
    contract_metadata(standard(standard = "wallet-policy", version = "0.1.0"))
)]
#[derive(PanicOnDefault)]
#[repr(transparent)]
pub struct Contract(State);

#[near]
impl PolicyExtension for Contract {
    #[payable]
    fn p_execute(&mut self, request: Request) -> Promise {
        self.execute(request).unwrap_or_else(|err| err.panic())
    }

    #[payable]
    fn p_set_policy(&mut self, account_id: AccountId, source: String) {
        self.set_policy(&account_id, &source)
            .unwrap_or_else(|err| err.panic());
    }

    fn p_remove_policy(&mut self, account_id: AccountId) {
        self.remove_policy(&account_id)
            .unwrap_or_else(|err| err.panic());
    }

    fn p_policy(&self, account_id: AccountId) -> Option<String> {
        Self::policy(&account_id)
    }

    fn p_wallet_id(&self) -> AccountId {
        self.0.wallet_id.clone()
    }

    fn p_check(&self, account_id: AccountId, request: Request) -> bool {
        // views have no deposit, so check as if the request was fully funded
        let deposit = request.total_deposit().max(NearToken::from_yoctonear(1));

        self.authorize(&account_id, &request, deposit).is_ok()
    }
}

impl Contract {
    fn execute(&self, request: Request) -> Result<Promise> {
        let caller = env::predecessor_account_id();
        let deposit = env::attached_deposit();

        self.authorize(&caller, &request, deposit)?;

        Ok(ext_wallet::ext(self.0.wallet_id.clone())
            .with_attached_deposit(deposit)
            // If there is not enough gas left for the wallet to execute the
            // request, then this receipt fails as a whole, before anything
            // is forwarded.
            .with_static_gas(request.estimate_gas())
            .with_unused_gas_weight(1)
            .w_execute_extension(request)
            // do not keep deposits of callers if the wallet rejects the call
            .refund_to(caller))
    }

    fn authorize(
        &self,
        caller: &AccountIdRef,
        request: &Request,
        deposit: NearToken,
    ) -> Result<()> {
        let source = Self::policy(caller).ok_or_else(|| Error::NoPolicy(caller.to_owned()))?;

        check_envelope(
            request,
            &self.0.wallet_id,
            &env::current_account_id(),
            deposit,
        )?;

        evaluate(
            &source,
            &Context {
                caller,
                wallet: &self.0.wallet_id,
                now: env::block_timestamp() / NANOS_PER_SEC,
            },
            request,
        )
    }

    fn set_policy(&self, account_id: &AccountIdRef, source: &str) -> Result<()> {
        self.require_wallet()?;

        validate(source)?;
        env::storage_write(&Self::policy_key(account_id), source.as_bytes());
        Event::PolicySet { account_id }.emit();

        Ok(())
    }

    fn remove_policy(&self, account_id: &AccountIdRef) -> Result<()> {
        self.require_wallet()?;

        if !env::storage_remove(&Self::policy_key(account_id)) {
            return Err(Error::NoPolicy(account_id.to_owned()));
        }
        Event::PolicyRemoved { account_id }.emit();

        Ok(())
    }

    fn require_wallet(&self) -> Result<()> {
        if env::predecessor_account_id() != self.0.wallet_id {
            return Err(Error::NotWallet);
        }

        Ok(())
    }

    fn policy(account_id: &AccountIdRef) -> Option<String> {
        env::storage_read(&Self::policy_key(account_id))
            .and_then(|source| String::from_utf8(source).ok())
    }

    fn policy_key(account_id: &AccountIdRef) -> Vec<u8> {
        [&[POLICY_PREFIX], account_id.as_str().as_bytes()].concat()
    }
}

/// Events emitted by the policy extension.
#[near(event_json(standard = "wallet-policy"))]
enum Event<'a> {
    /// A policy of `account_id` has been set or replaced.
    #[event_version("1.0.0")]
    PolicySet { account_id: &'a AccountIdRef },

    /// The policy of `account_id` has been removed.
    #[event_version("1.0.0")]
    PolicyRemoved { account_id: &'a AccountIdRef },
}

#[cfg(test)]
mod tests {
    use defuse_wallet::{NearPromise, WalletOp, actions::FunctionCall};
    use near_sdk::{
        mock::MockAction,
        test_utils::{VMContextBuilder, get_created_receipts, get_logs},
        testing_env,
    };

    use super::*;

    const WALLET: &str = "wallet.near";
    const EXTENSION: &str = "policy.near";
    const CALLER: &str = "linked.near";

    const USDC_CAP: &str = r#"
        receiver_id == "intents.near"
            && method == "mt_transfer"
            && args.token_id == "nep141:usdc.near"
            && u128(args.amount) <= 100000000
    "#;

    const ONE_YOCTO: NearToken = NearToken::from_yoctonear(1);

    fn id(account_id: &str) -> AccountId {
        account_id.parse().unwrap()
    }

    /// Returns the contract as it is seen by a call from `predecessor`.
    /// Storage is kept between calls within a test.
    fn called_by(predecessor: &str, deposit: NearToken) -> Contract {
        testing_env!(
            VMContextBuilder::new()
                .current_account_id(id(EXTENSION))
                .predecessor_account_id(id(predecessor))
                .attached_deposit(deposit)
                .build()
        );
        Contract(State::new(id(WALLET)))
    }

    fn set_policy(account_id: &str, source: &str) -> Result<()> {
        called_by(WALLET, NearToken::ZERO).set_policy(&id(account_id), source)
    }

    fn remove_policy(account_id: &str) -> Result<()> {
        called_by(WALLET, NearToken::ZERO).remove_policy(&id(account_id))
    }

    fn mt_transfer(amount: &str) -> Request {
        Request::new().external([NearPromise::new(id("intents.near")).function_call(
            FunctionCall::name("mt_transfer")
                .args(format!(
                    r#"{{"receiver_id":"merchant.near","token_id":"nep141:usdc.near","amount":"{amount}"}}"#
                ))
                .attach_deposit(ONE_YOCTO),
        )])
    }

    #[test]
    fn only_wallet_changes_policies() {
        for predecessor in [CALLER, EXTENSION, "other.near"] {
            assert_eq!(
                called_by(predecessor, NearToken::ZERO).set_policy(&id(CALLER), "true"),
                Err(Error::NotWallet),
            );
        }
        assert_eq!(
            called_by(WALLET, NearToken::ZERO).p_policy(id(CALLER)),
            None
        );

        assert_eq!(set_policy(CALLER, "true"), Ok(()));

        for predecessor in [CALLER, EXTENSION, "other.near"] {
            assert_eq!(
                called_by(predecessor, NearToken::ZERO).remove_policy(&id(CALLER)),
                Err(Error::NotWallet),
            );
        }
        assert_eq!(
            called_by(WALLET, NearToken::ZERO)
                .p_policy(id(CALLER))
                .as_deref(),
            Some("true"),
        );
    }

    #[test]
    fn set_replace_and_remove_policy() {
        assert_eq!(set_policy(CALLER, USDC_CAP), Ok(()));
        let contract = called_by(CALLER, NearToken::ZERO);
        assert_eq!(contract.p_policy(id(CALLER)).as_deref(), Some(USDC_CAP));
        assert_eq!(contract.p_policy(id("other.near")), None);
        assert_eq!(contract.p_wallet_id(), WALLET);

        assert_eq!(set_policy(CALLER, "false"), Ok(()));
        assert_eq!(
            called_by(CALLER, NearToken::ZERO)
                .p_policy(id(CALLER))
                .as_deref(),
            Some("false"),
        );

        assert_eq!(remove_policy(CALLER), Ok(()));
        assert_eq!(
            called_by(CALLER, NearToken::ZERO).p_policy(id(CALLER)),
            None
        );
        assert_eq!(remove_policy(CALLER), Err(Error::NoPolicy(id(CALLER))));
    }

    #[test]
    fn invalid_policy_is_not_stored() {
        assert_eq!(set_policy(CALLER, USDC_CAP), Ok(()));

        assert!(matches!(
            set_policy(CALLER, "method =="),
            Err(Error::InvalidPolicy(_)),
        ));
        assert_eq!(set_policy(CALLER, ""), Err(Error::EmptyPolicy));
        assert_eq!(
            called_by(CALLER, NearToken::ZERO)
                .p_policy(id(CALLER))
                .as_deref(),
            Some(USDC_CAP),
        );
    }

    #[test]
    fn emits_events() {
        assert_eq!(set_policy(CALLER, "true"), Ok(()));
        assert_eq!(
            get_logs(),
            [
                r#"EVENT_JSON:{"standard":"wallet-policy","version":"1.0.0","event":"policy_set","data":{"account_id":"linked.near"}}"#
            ],
        );

        assert_eq!(remove_policy(CALLER), Ok(()));
        assert_eq!(
            get_logs(),
            [
                r#"EVENT_JSON:{"standard":"wallet-policy","version":"1.0.0","event":"policy_removed","data":{"account_id":"linked.near"}}"#
            ],
        );
    }

    #[test]
    fn caller_without_policy_is_rejected() {
        assert_eq!(set_policy("other.near", "true"), Ok(()));

        assert_eq!(
            called_by(CALLER, ONE_YOCTO)
                .execute(mt_transfer("1"))
                .map(drop),
            Err(Error::NoPolicy(id(CALLER))),
        );
        assert!(get_created_receipts().is_empty());
    }

    #[test]
    fn allowed_request_is_forwarded_to_wallet() {
        assert_eq!(set_policy(CALLER, USDC_CAP), Ok(()));

        let request = mt_transfer("100000000");
        let promise = called_by(CALLER, ONE_YOCTO)
            .execute(request.clone())
            .unwrap();
        // promises are scheduled once they are dropped
        drop(promise);

        let [receipt] = get_created_receipts().try_into().unwrap();
        assert_eq!(receipt.receiver_id, WALLET);

        let actions: [MockAction; 2] = receipt.actions.try_into().unwrap();
        let [
            MockAction::SetRefundTo {
                refund_to_account_id,
                ..
            },
            MockAction::FunctionCallWeight {
                method_name,
                args,
                attached_deposit,
                prepaid_gas,
                ..
            },
        ] = actions
        else {
            panic!("expected a function call with refunds redirected");
        };
        // a deposit that the wallet does not accept returns to the caller
        assert_eq!(refund_to_account_id, CALLER);
        assert_eq!(method_name, b"w_execute_extension");
        assert_eq!(attached_deposit, ONE_YOCTO);
        assert_eq!(prepaid_gas, request.estimate_gas());

        // the wallet gets exactly the request that was validated
        let args: near_sdk::serde_json::Value = near_sdk::serde_json::from_slice(&args).unwrap();
        assert_eq!(args, near_sdk::serde_json::json!({ "request": request }),);
    }

    #[test]
    fn denied_request_is_not_forwarded() {
        assert_eq!(set_policy(CALLER, USDC_CAP), Ok(()));

        assert_eq!(
            called_by(CALLER, ONE_YOCTO)
                .execute(mt_transfer("100000001"))
                .map(drop),
            Err(Error::Denied {
                promise: 0,
                action: 0
            }),
        );
        assert!(get_created_receipts().is_empty());
    }

    #[test]
    fn envelope_applies_even_to_permissive_policies() {
        assert_eq!(set_policy(CALLER, "true"), Ok(()));

        // internal operations of the wallet
        assert_eq!(
            called_by(CALLER, ONE_YOCTO)
                .execute(mt_transfer("1").internal([WalletOp::add_extension(id(CALLER))]))
                .map(drop),
            Err(Error::InternalOpsNotAllowed),
        );

        // changing policies through the wallet
        let set_own_policy = Request::new().external([NearPromise::new(id(EXTENSION))
            .function_call(FunctionCall::name("p_set_policy").attach_deposit(ONE_YOCTO))]);
        assert_eq!(
            called_by(CALLER, ONE_YOCTO)
                .execute(set_own_policy)
                .map(drop),
            Err(Error::ReceiverNotAllowed(id(EXTENSION))),
        );

        // spending NEAR of the wallet
        assert_eq!(
            called_by(CALLER, NearToken::ZERO)
                .execute(mt_transfer("1"))
                .map(drop),
            Err(Error::InsufficientDeposit {
                attached: 0,
                required: 1,
            }),
        );

        assert!(get_created_receipts().is_empty());
    }

    #[test]
    fn check_does_not_need_deposit() {
        assert_eq!(set_policy(CALLER, USDC_CAP), Ok(()));
        let contract = called_by("anyone.near", NearToken::ZERO);

        assert!(contract.p_check(id(CALLER), mt_transfer("1")));
        assert!(!contract.p_check(id(CALLER), mt_transfer("100000001")));
        assert!(!contract.p_check(id("other.near"), mt_transfer("1")));
        assert!(!contract.p_check(
            id(CALLER),
            mt_transfer("1").internal([WalletOp::disable_signature()]),
        ));

        assert!(get_created_receipts().is_empty());
    }

    #[test]
    fn state_init_storage() {
        let state = State::new(id(WALLET));

        assert_eq!(
            state.as_storage(),
            [(STATE_KEY.to_vec(), near_sdk::borsh::to_vec(&state).unwrap())].into(),
        );
    }
}
