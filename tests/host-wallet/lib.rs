//! Host tests compile the actual firmware wallet modules, without board,
//! seed-storage, release-signing, or flashing code. Public test vectors only.
extern crate alloc;
#[macro_export]
macro_rules! log {
    ($($argument:tt)*) => {};
}
pub mod wallet;

#[cfg(test)]
mod tests {
    use super::wallet;
    #[test]
    fn existing_kspt_regressions() {
        let (passed, total) = wallet::pskt::run_pskt_tests();
        assert_eq!(
            passed, total,
            "Existing firmware KSPT self-tests must all pass"
        );
    }
    #[test]
    fn network_encoder_preserves_mainnet_and_legacy_address_vectors() {
        let (passed, total) = wallet::address::run_address_tests();
        assert_eq!(passed, total);
        for kind in [wallet::address::AddressType::P2PK, wallet::address::AddressType::P2SH] {
            let mut old = [0; wallet::address::MAX_ADDR_LEN];
            let mut new = [0; wallet::address::MAX_ADDR_LEN];
            assert_eq!(wallet::address::encode_address_str(&[0x42;32],kind,&mut old),
                wallet::address::encode_network_address(&[0x42;32],kind,false,&mut new));
        }
    }
    #[test]
    fn existing_derivation_and_crypto_regressions() {
        for (passed, total) in [
            wallet::bip32::run_bip32_tests(),
            wallet::bip39::run_bip39_tests(),
            wallet::schnorr::run_schnorr_tests(),
            wallet::sighash::run_sighash_tests(),
        ] {
            assert_eq!(
                passed, total,
                "Existing firmware cryptography self-tests must all pass"
            );
        }
    }
}

/// Expose device review facts to the separate public-vector test driver.
pub fn vault_review(tx: &wallet::transaction::Transaction) -> Result<serde_json::Value, String> {
    let r = wallet::vault_signing::review(tx).map_err(|e| format!("review: {e:?}"))?;
    let key: [u8; 32] = r.destination[3..35].try_into().unwrap();
    let mut buffer = [0u8; wallet::address::MAX_ADDR_LEN];
    Ok(
        serde_json::json!({"action":r.action,"daa":r.daa,"absolute":r.absolute,"version":r.version,
        "network":r.network,"recovery":r.recovery,
        "destination":wallet::address::encode_vault_address(&key,r.network==1,&mut buffer)}),
    )
}

/// Exercise the exact production encoder for every standard funding output.
pub fn funding_review(tx: &wallet::transaction::Transaction) -> serde_json::Value {
    let addresses: Vec<String> = tx.outputs[..tx.num_outputs].iter().map(|output| {
        let spk = &output.script_public_key;
        let (kind, start) = if spk.script_len == 35 { (wallet::address::AddressType::P2SH, 2) }
            else { (wallet::address::AddressType::P2PK, 1) };
        let key = spk.script[start..start+32].try_into().unwrap();
        let mut buf = [0; wallet::address::MAX_ADDR_LEN];
        wallet::address::encode_network_address(&key, kind, tx.funding_network == 2, &mut buf).to_string()
    }).collect();
    serde_json::json!({"network":tx.funding_network-1,"destinations":addresses})
}
