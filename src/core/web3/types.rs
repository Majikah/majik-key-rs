//! Port of `core/web3/types.ts`.

use crate::core::web3::bitcoin::types::MajikKeyBitcoinNamespace;
use crate::core::web3::ethereum::types::MajikKeyEthereumNamespace;
use crate::core::web3::solana::types::MajikKeySolanaNamespace;

/// @experimental
/// Aggregate namespace for optional wallet features derived from a Majik Key account.
///
/// This namespace is experimental. Bitcoin and Ethereum are present only when their
/// key slots were requested; Solana is derived from the core Ed25519 key when unlocked.
pub struct MajikKeyWeb3Namespace {
    /// Solana key view derived on demand from the account's Ed25519 key.
    pub solana: MajikKeySolanaNamespace,
    /// Optional Bitcoin key namespace; present when `web3:btc` was added.
    pub bitcoin: Option<MajikKeyBitcoinNamespace>,
    /// Optional Ethereum key namespace; present when `web3:eth` was added.
    pub ethereum: Option<MajikKeyEthereumNamespace>,
}
