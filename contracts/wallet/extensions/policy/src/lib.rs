//! Pure part of the wallet policy extension.
//!
//! A policy is a raw [rhai](https://rhai.rs) script: a boolean predicate that
//! is evaluated once for every action of a wallet [`Request`]. The request is
//! authorized only if the policy returns `true` for each of its actions.
//!
//! Nothing here calls the host, so policies can be evaluated and tested
//! natively, exactly as the contract evaluates them.
//!
//! # Constants available to a policy
//!
//! | Name          | Type        | Meaning                                         |
//! |---------------|-------------|-------------------------------------------------|
//! | `caller`      | string      | Account that asked to execute the request       |
//! | `wallet`      | string      | Master wallet                                   |
//! | `now`         | integer     | Block timestamp, in seconds                     |
//! | `receiver_id` | string      | Receiver of the promise                         |
//! | `kind`        | string      | `function_call` or `transfer`                   |
//! | `method`      | string      | Function name, empty for a transfer             |
//! | `args`        | map or unit | JSON arguments, unit if not a strict JSON object |
//! | `deposit`     | u128        | Attached or transferred NEAR, in yoctoNEAR      |
//!
//! # What a policy can do
//!
//! The engine has no packages, so a policy is limited to literals, `let`
//! variables, `if` and `switch` expressions, integer arithmetic, string
//! concatenation, `&&`, `||`, `!`, comparisons and `type_of()`. There are no
//! loops, functions, modules or floats.
//!
//! Token amounts are `u128`, constructed with `u128("...")` from a decimal
//! string or with `u128(...)` from an integer, and comparable with integers.
//!
//! Comparisons are strict: values of different kinds, e.g. a string and an
//! integer, cannot be compared. Such a comparison is an error, and any error
//! denies the request.

#[cfg(feature = "contract")]
pub mod contract;
mod engine;
mod json;
mod state;

pub use self::state::*;

use defuse_wallet::{AccountId, AccountIdRef, NearToken, Request, actions::NearAction};

/// Maximum length of a policy source, in bytes.
pub const MAX_POLICY_LEN: usize = 4 * 1024;

pub type Result<T, E = Error> = ::core::result::Result<T, E>;

/// Who asks to execute a request, and when.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    /// Account that asked to execute the request.
    pub caller: &'a AccountIdRef,
    /// Master wallet the request is executed on behalf of.
    pub wallet: &'a AccountIdRef,
    /// Block timestamp, in seconds since Unix epoch.
    pub now: u64,
}

/// A reason why a request or a policy was rejected.
#[cfg_attr(feature = "contract", derive(::near_sdk::FunctionError))]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("policy denied action #{action} of promise #{promise}")]
    Denied { promise: usize, action: usize },

    #[error("policy is empty")]
    EmptyPolicy,

    #[error("request has no actions")]
    EmptyRequest,

    #[error("insufficient deposit: attached {attached}, required {required} yoctoNEAR")]
    InsufficientDeposit { attached: u128, required: u128 },

    #[error("internal operations are not allowed")]
    InternalOpsNotAllowed,

    #[error("invalid policy: {0}")]
    InvalidPolicy(String),

    #[error("no policy for '{0}'")]
    NoPolicy(AccountId),

    #[error("only the wallet can change policies")]
    NotWallet,

    #[error("policy failed: {0}")]
    PolicyFailed(String),

    #[error("policy is too long: {0} bytes")]
    PolicyTooLong(usize),

    #[error("promises to '{0}' are not allowed")]
    ReceiverNotAllowed(AccountId),

    #[error("`refund_to` is not allowed")]
    RefundToNotAllowed,

    #[error("unsupported promise action")]
    UnsupportedAction,
}

/// Checks that `source` can be set as a policy, i.e. that it is not empty,
/// not too long and compiles.
///
/// It does not prove that the policy returns a boolean: that is checked each
/// time the policy is [evaluated](evaluate).
pub fn validate(source: &str) -> Result<()> {
    engine::compile(&engine::new(), source).map(drop)
}

/// Checks the part of a request that no policy can relax.
///
/// A request executed on behalf of the wallet by a delegated caller:
/// * has no internal operations, so it cannot change extensions or the
///   signature mode of the wallet
/// * calls neither the wallet nor the extension itself, so it cannot change
///   any policy
/// * consists only of function calls and transfers
/// * does not redirect refunds
/// * is fully funded by the caller, so it never spends NEAR of the wallet
pub fn check_envelope(
    request: &Request,
    wallet: &AccountIdRef,
    extension: &AccountIdRef,
    attached_deposit: NearToken,
) -> Result<()> {
    if !request.internal.is_empty() {
        return Err(Error::InternalOpsNotAllowed);
    }

    if request.external.is_empty() {
        return Err(Error::EmptyRequest);
    }

    for promise in &request.external {
        let receiver_id: &AccountIdRef = &promise.receiver_id;

        if receiver_id == wallet || receiver_id == extension {
            return Err(Error::ReceiverNotAllowed(promise.receiver_id.clone()));
        }

        if promise.refund_to.is_some() {
            return Err(Error::RefundToNotAllowed);
        }

        if promise.actions.is_empty() {
            return Err(Error::EmptyRequest);
        }

        if !promise.actions.iter().all(|action| {
            matches!(
                action,
                NearAction::FunctionCall(_) | NearAction::Transfer(_)
            )
        }) {
            return Err(Error::UnsupportedAction);
        }
    }

    // the wallet itself requires a non-zero deposit
    let required = request.total_deposit().max(NearToken::from_yoctonear(1));

    if attached_deposit < required {
        return Err(Error::InsufficientDeposit {
            attached: attached_deposit.as_yoctonear(),
            required: required.as_yoctonear(),
        });
    }

    Ok(())
}

/// Evaluates the policy `source` for every action of `request`.
///
/// Returns `Ok(())` only if the policy returned `true` for each action.
/// Anything else is an error: a `false` result, a result that is not a
/// boolean, a failure of the policy or a request without actions.
///
/// This does not include [`check_envelope()`], which callers MUST also apply.
pub fn evaluate(source: &str, ctx: &Context<'_>, request: &Request) -> Result<()> {
    let engine = engine::new();
    let ast = engine::compile(&engine, source)?;

    let mut evaluated = false;

    for (promise_index, promise) in request.external.iter().enumerate() {
        for (action_index, action) in promise.actions.iter().enumerate() {
            let mut scope = engine::scope(ctx, &promise.receiver_id, action)?;

            let allowed = engine
                .eval_ast_with_scope::<bool>(&mut scope, &ast)
                .map_err(|err| Error::PolicyFailed(err.to_string()))?;

            if !allowed {
                return Err(Error::Denied {
                    promise: promise_index,
                    action: action_index,
                });
            }

            evaluated = true;
        }
    }

    if !evaluated {
        return Err(Error::EmptyRequest);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use defuse_wallet::{NearPromise, WalletOp, actions::FunctionCall};

    use super::*;

    const CALLER: &str = "linked.near";
    const WALLET: &str = "wallet.near";
    const EXTENSION: &str = "policy.near";

    /// USDC transfers on NEAR Intents, at most 100 USDC each.
    const USDC_CAP: &str = r#"
        receiver_id == "intents.near"
            && method == "mt_transfer"
            && args.token_id == "nep141:usdc.near"
            && u128(args.amount) <= u128("100000000")
    "#;

    const ONE_YOCTO: NearToken = NearToken::from_yoctonear(1);

    fn id(account_id: &str) -> AccountId {
        account_id.parse().unwrap()
    }

    fn eval(source: &str, request: &Request) -> Result<()> {
        evaluate(
            source,
            &Context {
                caller: &id(CALLER),
                wallet: &id(WALLET),
                now: 1_800_000_000,
            },
            request,
        )
    }

    fn call(receiver_id: &str, method: &str, args: &str) -> NearPromise {
        NearPromise::new(id(receiver_id)).function_call(
            FunctionCall::name(method)
                .args(args)
                .attach_deposit(ONE_YOCTO),
        )
    }

    fn mt_transfer(amount: &str) -> NearPromise {
        call(
            "intents.near",
            "mt_transfer",
            &format!(
                r#"{{"receiver_id":"merchant.near","token_id":"nep141:usdc.near","amount":"{amount}"}}"#
            ),
        )
    }

    fn request(promises: impl IntoIterator<Item = NearPromise>) -> Request {
        Request::new().external(promises)
    }

    fn any_call() -> Request {
        request([call("any.near", "any", "{}")])
    }

    #[track_caller]
    fn assert_policy_failed(result: Result<()>, expected: &str) {
        match result {
            Err(Error::PolicyFailed(reason)) => {
                assert!(reason.contains(expected), "{reason}");
            }
            other => panic!("expected a failed policy, got {other:?}"),
        }
    }

    #[track_caller]
    fn assert_invalid(source: &str) {
        assert!(
            matches!(validate(source), Err(Error::InvalidPolicy(_))),
            "{source}"
        );
    }

    #[test]
    fn allows_within_cap() {
        assert_eq!(eval(USDC_CAP, &request([mt_transfer("100000000")])), Ok(()));
        assert_eq!(eval(USDC_CAP, &request([mt_transfer("1")])), Ok(()));
    }

    #[test]
    fn denies_over_cap() {
        assert_eq!(
            eval(USDC_CAP, &request([mt_transfer("100000001")])),
            Err(Error::Denied {
                promise: 0,
                action: 0
            }),
        );
    }

    #[test]
    fn denies_other_receiver_method_and_token() {
        let args = r#"{"receiver_id":"merchant.near","token_id":"nep141:usdc.near","amount":"1"}"#;

        for promise in [
            call("fake-intents.near", "mt_transfer", args),
            call("intents.near", "mt_transfer_call", args),
            call(
                "intents.near",
                "mt_transfer",
                r#"{"receiver_id":"merchant.near","token_id":"nep141:other.near","amount":"1"}"#,
            ),
        ] {
            assert!(matches!(
                eval(USDC_CAP, &request([promise])),
                Err(Error::Denied { .. })
            ));
        }
    }

    #[test]
    fn evaluates_every_action() {
        // an action that the policy does not allow cannot hide behind an
        // allowed one, neither in another promise...
        assert_eq!(
            eval(
                USDC_CAP,
                &request([mt_transfer("1"), mt_transfer("100000001")])
            ),
            Err(Error::Denied {
                promise: 1,
                action: 0
            }),
        );

        // ...nor in the same promise
        let promise = mt_transfer("1").function_call(
            FunctionCall::name("mt_transfer")
                .args(r#"{"token_id":"nep141:usdc.near","amount":"100000001"}"#),
        );
        assert_eq!(
            eval(USDC_CAP, &request([promise])),
            Err(Error::Denied {
                promise: 0,
                action: 1
            }),
        );

        assert_eq!(
            eval(USDC_CAP, &request([mt_transfer("1"), mt_transfer("2")])),
            Ok(())
        );
    }

    #[test]
    fn constants() {
        let source = r#"
            caller == "linked.near"
                && wallet == "wallet.near"
                && now == 1800000000
                && receiver_id == "any.near"
                && kind == "function_call"
                && method == "any"
                && deposit == u128(1)
        "#;
        assert_eq!(eval(source, &any_call()), Ok(()));

        let transfer =
            request([NearPromise::new(id("bob.near")).transfer(NearToken::from_yoctonear(5))]);
        let source = r#"
            kind == "transfer" && method == "" && args == () && deposit == u128("5")
        "#;
        assert_eq!(eval(source, &transfer), Ok(()));
    }

    #[test]
    fn result_must_be_boolean() {
        for source in ["42", r#""true""#, "()", "let allowed = true;"] {
            assert_policy_failed(eval(source, &any_call()), "");
        }

        assert_eq!(eval("true", &any_call()), Ok(()));
        assert_eq!(eval("let allowed = true; allowed", &any_call()), Ok(()));
        assert_eq!(eval("!false", &any_call()), Ok(()));
    }

    #[test]
    fn missing_property_fails() {
        assert_policy_failed(
            eval(
                r#"args.amout == "1""#,
                &request([call("any.near", "any", r#"{"amount":"1"}"#)]),
            ),
            "amout",
        );
    }

    #[test]
    fn arguments_that_are_not_strict_json() {
        for args in [
            "",
            "\x00\x01\x02",
            r#"{"amount":"1","amount":"100000001"}"#,
            r#"{"amount":1.0}"#,
        ] {
            let request = request([call("any.near", "any", args)]);

            // a policy that inspects such arguments fails...
            assert_policy_failed(eval(r#"args.amount == "1""#, &request), "");
            // ...while a policy can still tell that there is nothing to inspect
            assert_eq!(eval("args == ()", &request), Ok(()));
        }
    }

    #[test]
    fn u128_amounts() {
        for (source, expected) in [
            (
                r#"u128("340282366920938463463374607431768211455") > u128("1000000000000000000000000")"#,
                true,
            ),
            (r#"u128("1") == u128(1)"#, true),
            (r#"u128("1") != u128(1)"#, false),
            (r#"u128("2") < u128("10")"#, true),
            (r#"u128("10") >= u128("10")"#, true),
            (r#"u128("10") <= u128("9")"#, false),
        ] {
            let result = eval(source, &any_call());
            if expected {
                assert_eq!(result, Ok(()), "{source}");
            } else {
                assert!(matches!(result, Err(Error::Denied { .. })), "{source}");
            }
        }

        for source in [
            // out of range
            r#"u128("340282366920938463463374607431768211456") > u128(0)"#,
            r#"u128("-1") == u128(0)"#,
            "u128(-1) == u128(0)",
            // not a number
            r#"u128("1.5") == u128(1)"#,
            r#"u128("") == u128(0)"#,
        ] {
            assert_policy_failed(eval(source, &any_call()), "invalid u128");
        }
    }

    #[test]
    fn numbers_of_both_kinds_are_comparable() {
        for source in [
            "deposit == 1 && deposit > 0 && deposit != 0 && deposit <= 1",
            "1 == deposit && 0 < deposit && 2 >= deposit",
            r#"u128("18446744073709551616") > 9223372036854775807"#,
            // a negative integer is less than any unsigned one
            "u128(0) > -1 && -1 < u128(0) && u128(0) != -1",
            "2 > 1 && -2 < -1 && 7 == 7 && 7 != 8",
        ] {
            assert_eq!(eval(source, &any_call()), Ok(()), "{source}");
        }
    }

    #[test]
    fn values_of_different_kinds_are_not_comparable() {
        let request = request([call(
            "any.near",
            "any",
            r#"{"amount":"5","n":7,"memo":null}"#,
        )]);

        // built-in rhai comparisons would make each of these `true`
        for source in [
            "args.amount != 0",
            r#"args.n != "7""#,
            r#"deposit != "0""#,
            "args.memo != 1",
            "!(args.amount == 5)",
            "!(method == true)",
            "if args.amount > 1 { false } else { true }",
            "args != ()",
            "args.memo != args",
        ] {
            assert_policy_failed(eval(source, &request), "cannot compare");
        }

        // values of the same kind are still comparable
        for source in [
            r#"args.amount == "5" && args.amount != "6" && args.amount < "6""#,
            "args.n == 7 && args.memo == ()",
            r#"true != false && method != "other""#,
            r#"type_of(args) == "map" && type_of(args.memo) == "()""#,
        ] {
            assert_eq!(eval(source, &request), Ok(()), "{source}");
        }
    }

    #[test]
    fn constants_cannot_be_changed() {
        assert_policy_failed(
            eval(r#"let caller = "owner.near"; true"#, &any_call()),
            "caller",
        );
        assert_policy_failed(
            eval(r#"caller = "owner.near"; true"#, &any_call()),
            "caller",
        );
    }

    #[test]
    fn functions_outside_of_the_policy_api_fail() {
        for source in [
            "method.len() == 3",
            r#"method.starts_with("an")"#,
            r#"method in ["any", "other"]"#,
            r#"print("x"); true"#,
        ] {
            assert_policy_failed(eval(source, &any_call()), "Function not found");
        }
    }

    #[test]
    fn integer_overflow_fails() {
        assert_policy_failed(eval("9223372036854775807 + 1 > 0", &any_call()), "overflow");
    }

    #[test]
    fn rejects_invalid_policies() {
        for source in [
            // syntax error
            "method ==",
            // unknown variable
            r#"metod == "any""#,
            // loops
            "while true {} true",
            "loop { break; } true",
            "for x in [1, 2] {} true",
            // functions
            "fn f() { true } f()",
            // dynamic evaluation
            r#"eval("true")"#,
            // a variable cannot be defined twice
            "let x = 1; let x = 2; true",
        ] {
            assert_invalid(source);
            assert!(
                matches!(eval(source, &any_call()), Err(Error::InvalidPolicy(_))),
                "{source}"
            );
        }

        assert_eq!(validate(USDC_CAP), Ok(()));
    }

    #[test]
    fn rejects_empty_policies() {
        for source in ["", " ", "\n\t "] {
            assert_eq!(validate(source), Err(Error::EmptyPolicy), "{source:?}");
            assert_eq!(
                eval(source, &any_call()),
                Err(Error::EmptyPolicy),
                "{source:?}"
            );
        }
    }

    #[test]
    fn policy_length_is_limited() {
        let padding = " ".repeat(MAX_POLICY_LEN - "true".len());
        assert_eq!(validate(&format!("true{padding}")), Ok(()));
        assert_eq!(
            validate(&format!("true {padding}")),
            Err(Error::PolicyTooLong(MAX_POLICY_LEN + 1)),
        );
    }

    #[test]
    fn operations_are_limited() {
        let source = format!("let x = 0; {} true", "x += 1;".repeat(580));
        assert!(source.len() <= MAX_POLICY_LEN);
        assert_eq!(validate(&source), Ok(()));
        assert_policy_failed(eval(&source, &any_call()), "Too many operations");

        let source = format!("let x = 0; {} true", "x += 1;".repeat(100));
        assert_eq!(eval(&source, &any_call()), Ok(()));
    }

    #[test]
    fn expression_depth_is_limited() {
        let deep = format!("0{} == 0", " + 0".repeat(40));
        assert_invalid(&deep);

        let shallow = format!("0{} == 0", " + 0".repeat(20));
        assert_eq!(eval(&shallow, &any_call()), Ok(()));
    }

    #[test]
    fn empty_request() {
        assert_eq!(eval("true", &Request::new()), Err(Error::EmptyRequest));
        assert_eq!(
            eval("true", &request([NearPromise::new(id("any.near"))])),
            Err(Error::EmptyRequest),
        );
    }

    fn envelope(request: &Request, attached_deposit: NearToken) -> Result<()> {
        check_envelope(request, &id(WALLET), &id(EXTENSION), attached_deposit)
    }

    #[test]
    fn envelope_accepts_calls_and_transfers() {
        let request = request([
            mt_transfer("1"),
            NearPromise::new(id("bob.near")).transfer(NearToken::from_yoctonear(5)),
        ]);
        assert_eq!(envelope(&request, NearToken::from_yoctonear(6)), Ok(()));
    }

    #[test]
    fn envelope_rejects_internal_operations() {
        for op in [
            WalletOp::add_extension(id("evil.near")),
            WalletOp::remove_extension(id(EXTENSION)),
            WalletOp::enable_signature(),
            WalletOp::disable_signature(),
        ] {
            assert_eq!(
                envelope(&any_call().internal([op]), ONE_YOCTO),
                Err(Error::InternalOpsNotAllowed),
            );
        }
    }

    #[test]
    fn envelope_rejects_calls_to_wallet_and_extension() {
        for receiver_id in [WALLET, EXTENSION] {
            assert_eq!(
                envelope(
                    &request([mt_transfer("1"), call(receiver_id, "p_set_policy", "{}")]),
                    NearToken::from_yoctonear(2),
                ),
                Err(Error::ReceiverNotAllowed(id(receiver_id))),
            );
        }
    }

    #[test]
    fn envelope_rejects_refund_to() {
        assert_eq!(
            envelope(
                &request([mt_transfer("1").refund_to(id(CALLER))]),
                ONE_YOCTO
            ),
            Err(Error::RefundToNotAllowed),
        );
    }

    #[test]
    fn envelope_rejects_empty_requests() {
        assert_eq!(
            envelope(&Request::new(), ONE_YOCTO),
            Err(Error::EmptyRequest)
        );
        assert_eq!(
            envelope(&request([NearPromise::new(id("any.near"))]), ONE_YOCTO),
            Err(Error::EmptyRequest),
        );
    }

    #[test]
    fn envelope_requires_caller_to_fund_deposits() {
        let request = request([
            mt_transfer("1"),
            NearPromise::new(id("bob.near")).transfer(NearToken::from_near(1)),
        ]);
        let required = NearToken::from_near(1).saturating_add(ONE_YOCTO);

        assert_eq!(envelope(&request, required), Ok(()));
        assert_eq!(
            envelope(&request, NearToken::from_near(1)),
            Err(Error::InsufficientDeposit {
                attached: NearToken::from_near(1).as_yoctonear(),
                required: required.as_yoctonear(),
            }),
        );

        // the wallet requires a non-zero deposit even if promises need none
        let free = Request::new()
            .external([NearPromise::new(id("any.near")).function_call(FunctionCall::name("any"))]);
        assert_eq!(envelope(&free, ONE_YOCTO), Ok(()));
        assert_eq!(
            envelope(&free, NearToken::ZERO),
            Err(Error::InsufficientDeposit {
                attached: 0,
                required: 1,
            }),
        );
    }
}
