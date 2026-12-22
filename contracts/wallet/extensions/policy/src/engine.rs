//! Rhai engine configuration and the constants a policy can read.

use core::cmp::Ordering;

use defuse_wallet::{AccountIdRef, actions::NearAction};
use rhai::{AST, Dynamic, Engine, EvalAltResult, INT, NativeCallContext, Scope};

use crate::{Context, Error, MAX_POLICY_LEN, Result, json};

/// Maximum number of rhai operations per evaluation of a policy.
const MAX_OPERATIONS: u64 = 2_000;
/// Maximum nesting depth of expressions and statements of a policy.
const MAX_EXPR_DEPTH: usize = 32;
/// Maximum number of variables a policy can define.
const MAX_VARIABLES: usize = 32;
/// Maximum length, in bytes, of a string a policy can produce.
const MAX_STRING_SIZE: usize = 4 * 1024;
/// Maximum number of elements of an array a policy can produce.
const MAX_ARRAY_SIZE: usize = 64;
/// Maximum number of properties of an object map a policy can produce.
const MAX_MAP_SIZE: usize = 64;

/// Unsigned 128-bit integer for token amounts: rhai integers are `i64`,
/// which is too small for amounts of tokens with 18 or 24 decimals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct U128(u128);

/// Creates an engine that fails closed and bounds the work of a policy.
pub fn new() -> Engine {
    let mut engine = Engine::new_raw();

    engine
        // policies are evaluated once per action, so they need no loops
        .set_allow_looping(false)
        // constants cannot be hidden by a variable with the same name
        .set_allow_shadowing(false)
        // unknown variables are rejected when a policy is compiled
        .set_strict_variables(true)
        // reading a missing property is an error instead of unit
        .set_fail_on_invalid_map_property(true)
        // operators registered below take precedence over built-in ones
        .set_fast_operators(false)
        .set_max_operations(MAX_OPERATIONS)
        .set_max_expr_depths(MAX_EXPR_DEPTH)
        .set_max_variables(MAX_VARIABLES)
        .set_max_string_size(MAX_STRING_SIZE)
        .set_max_array_size(MAX_ARRAY_SIZE)
        .set_max_map_size(MAX_MAP_SIZE)
        .disable_symbol("eval");

    engine
        // a raw engine has no packages, hence no unary operators
        .register_fn("!", |x: bool| !x)
        .register_type_with_name::<U128>("u128")
        .register_fn("u128", |s: &str| -> Result<U128, Box<EvalAltResult>> {
            s.parse()
                .map(U128)
                .map_err(|_| format!("invalid u128: '{s}'").into())
        })
        .register_fn("u128", |i: INT| -> Result<U128, Box<EvalAltResult>> {
            u128::try_from(i)
                .map(U128)
                .map_err(|_| format!("invalid u128: {i}").into())
        });

    for (op, test) in COMPARISONS {
        engine.register_fn(
            op,
            move |ctx: NativeCallContext,
                  a: Dynamic,
                  b: Dynamic|
                  -> Result<bool, Box<EvalAltResult>> {
                compare(&ctx, &a, &b).map(test)
            },
        );
    }

    engine
}

/// Tells whether an ordering of operands satisfies a comparison operator.
type Comparison = fn(Ordering) -> bool;

/// Comparison operators available to a policy.
const COMPARISONS: [(&str, Comparison); 6] = [
    ("==", Ordering::is_eq),
    ("!=", Ordering::is_ne),
    ("<", Ordering::is_lt),
    ("<=", Ordering::is_le),
    (">", Ordering::is_gt),
    (">=", Ordering::is_ge),
];

/// Compares two values of the same kind: numbers, strings, booleans or units.
///
/// Built-in comparison of values of different types never fails in rhai:
/// `==` is `false` and `!=` is `true`. A slip like `args.amount != 0`, where
/// the amount is a string, would then silently allow an action. Here such a
/// comparison fails instead, which denies the request.
fn compare(
    ctx: &NativeCallContext<'_>,
    a: &Dynamic,
    b: &Dynamic,
) -> Result<Ordering, Box<EvalAltResult>> {
    if let (Some(a), Some(b)) = (Number::of(a), Number::of(b)) {
        return Ok(a.cmp(b));
    }
    if let (Ok(a), Ok(b)) = (a.as_immutable_string_ref(), b.as_immutable_string_ref()) {
        return Ok(a.as_str().cmp(b.as_str()));
    }
    if let (Ok(a), Ok(b)) = (a.as_bool(), b.as_bool()) {
        return Ok(a.cmp(&b));
    }
    if a.is_unit() && b.is_unit() {
        return Ok(Ordering::Equal);
    }

    let engine = ctx.engine();
    Err(format!(
        "cannot compare {} with {}",
        engine.map_type_name(a.type_name()),
        engine.map_type_name(b.type_name()),
    )
    .into())
}

/// A number of either kind that a policy can compare with another one.
#[derive(Clone, Copy)]
enum Number {
    Int(INT),
    U128(u128),
}

impl Number {
    fn of(value: &Dynamic) -> Option<Self> {
        value.as_int().ok().map(Self::Int).or_else(|| {
            value
                .clone()
                .try_cast()
                .map(|U128(value)| Self::U128(value))
        })
    }

    fn cmp(self, other: Self) -> Ordering {
        match (self, other) {
            (Self::Int(a), Self::Int(b)) => a.cmp(&b),
            (Self::U128(a), Self::U128(b)) => a.cmp(&b),
            // a negative integer is less than any unsigned one
            (Self::Int(a), Self::U128(b)) => {
                u128::try_from(a).map_or(Ordering::Less, |a| a.cmp(&b))
            }
            (Self::U128(a), Self::Int(b)) => {
                u128::try_from(b).map_or(Ordering::Greater, |b| a.cmp(&b))
            }
        }
    }
}

/// Compiles a policy, rejecting empty sources, syntax errors and unknown
/// variables.
pub fn compile(engine: &Engine, source: &str) -> Result<AST> {
    // An empty policy compiles, but returns no boolean and so denies
    // everything. It is rather a source lost on the way than a policy.
    if source.trim().is_empty() {
        return Err(Error::EmptyPolicy);
    }

    if source.len() > MAX_POLICY_LEN {
        return Err(Error::PolicyTooLong(source.len()));
    }

    // Only the names matter here: the engine is built without the optimizer,
    // so values of constants are never inlined into the compiled policy.
    let scope = Constants::default().into_scope();

    engine
        .compile_with_scope(&scope, source)
        .map_err(|err| Error::InvalidPolicy(err.to_string()))
}

/// Returns the constants a policy can read while evaluating `action`.
pub fn scope(
    ctx: &Context<'_>,
    receiver_id: &AccountIdRef,
    action: &NearAction,
) -> Result<Scope<'static>> {
    let (kind, method, args, deposit) = match action {
        NearAction::FunctionCall(call) => (
            "function_call",
            call.function_name.as_str(),
            json::parse_args(&call.args),
            call.deposit,
        ),
        NearAction::Transfer(transfer) => ("transfer", "", Dynamic::UNIT, transfer.amount),
        _ => return Err(Error::UnsupportedAction),
    };

    Ok(Constants {
        caller: ctx.caller.as_str().into(),
        wallet: ctx.wallet.as_str().into(),
        now: Dynamic::from_int(INT::try_from(ctx.now).unwrap_or(INT::MAX)),
        receiver_id: receiver_id.as_str().into(),
        kind: kind.into(),
        method: method.into(),
        args,
        deposit: Dynamic::from(U128(deposit.as_yoctonear())),
    }
    .into_scope())
}

/// Constants a policy can read, one set per evaluated action.
#[derive(Default)]
struct Constants {
    /// Account that asked to execute the request.
    caller: Dynamic,
    /// Master wallet the request is executed on behalf of.
    wallet: Dynamic,
    /// Block timestamp, in seconds.
    now: Dynamic,
    /// Receiver of the promise that the action belongs to.
    receiver_id: Dynamic,
    /// `function_call` or `transfer`.
    kind: Dynamic,
    /// Name of the called function, empty for a transfer.
    method: Dynamic,
    /// Function call arguments, see [`json::parse_args`].
    args: Dynamic,
    /// Attached or transferred amount of NEAR, in yoctoNEAR.
    deposit: Dynamic,
}

impl Constants {
    fn into_scope(self) -> Scope<'static> {
        let Self {
            caller,
            wallet,
            now,
            receiver_id,
            kind,
            method,
            args,
            deposit,
        } = self;

        let mut scope = Scope::new();
        scope
            .push_constant_dynamic("caller", caller)
            .push_constant_dynamic("wallet", wallet)
            .push_constant_dynamic("now", now)
            .push_constant_dynamic("receiver_id", receiver_id)
            .push_constant_dynamic("kind", kind)
            .push_constant_dynamic("method", method)
            .push_constant_dynamic("args", args)
            .push_constant_dynamic("deposit", deposit);
        scope
    }
}
