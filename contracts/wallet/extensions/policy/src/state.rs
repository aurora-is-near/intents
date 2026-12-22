use defuse_wallet::AccountId;

/// Storage key for [`State`].
///
/// In contracts, use `#[near(contract_state(key = STATE_KEY))]`.
pub const STATE_KEY: &[u8] = b"";

/// State of the policy extension contract.
///
/// It never changes after initialization, so the account id of an extension
/// instance is derived from the global contract and the wallet it serves.
#[cfg_attr(
    feature = "borsh",
    derive(::borsh::BorshSerialize, ::borsh::BorshDeserialize),
    cfg_attr(feature = "abi", derive(::borsh::BorshSchema))
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// Master wallet: the only account that can change policies and the only
    /// one that allowed requests are forwarded to.
    pub wallet_id: AccountId,
}

impl State {
    /// Create a state of the extension that serves given wallet.
    #[must_use]
    #[inline]
    pub const fn new(wallet_id: AccountId) -> Self {
        Self { wallet_id }
    }

    /// Returns `data` for `UniversalStateInit` of an extension instance.
    ///
    /// See [NEP-655](https://github.com/near/NEPs/blob/master/neps/nep-0655.md) for more info
    #[cfg(feature = "borsh")]
    #[inline]
    pub fn as_storage(&self) -> ::std::collections::BTreeMap<Vec<u8>, Vec<u8>> {
        [(
            STATE_KEY.to_vec(),
            ::borsh::to_vec(self).unwrap_or_else(|_| unreachable!()),
        )]
        .into()
    }
}
