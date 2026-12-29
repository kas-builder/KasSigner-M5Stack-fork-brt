//! Host tests compile the actual firmware wallet modules, without board,
//! seed-storage, release-signing, or flashing code. Public test vectors only.
extern crate alloc;
#[macro_export]
macro_rules! log {
    ($($argument:tt)*) => {};
}
pub mod wallet;
#[path = "../../bootloader/src/qr/payload.rs"]
pub mod qr_payload;
pub mod qr {
    pub use crate::qr_payload as payload;
}

#[cfg(test)]
mod tests {
    use super::wallet;
    #[test]
    fn kip22_qr_exports_only_the_purpose_22_public_key() {
        let mut buf = [0; wallet::xpub::KPUB_MAX_LEN];
        let len = wallet::xpub::derive_kip22_qr(&[7; 64], false, &mut buf).unwrap();
        let label = core::str::from_utf8(&buf[..len]).unwrap();
        let key = label.strip_prefix("kip22:").unwrap();
        let encoded = wallet::xpub::import_kpub(key.as_bytes()).unwrap();
        let expected = wallet::bip32::derive_path(&[7; 64], &wallet::bip32::KIP22_ACCOUNT_PATH)
            .unwrap().to_xpub().unwrap();
        assert_eq!(encoded.pubkey, expected.pubkey);
        assert_eq!(encoded.chain_code, expected.chain_code);
        let len = wallet::xpub::derive_kip22_qr(&[7; 64], true, &mut buf).unwrap();
        let key = buf[..len].strip_prefix(b"kip22m:").unwrap();
        let mainnet = wallet::xpub::import_kpub(key).unwrap();
        assert_eq!(mainnet.pubkey, expected.pubkey);
        assert_eq!(mainnet.chain_code, expected.chain_code);
    }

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
    fn ecdsa_display_preserves_all_33_bytes() {
        use wallet::address::{AddressType, MAX_ADDR_LEN, encode_address_str, encode_network_address};
        let key: [u8;33] = hex::decode("02f1d3780546da20728ea8a1f5e5e51b8438002cd7c8382aafa7ddf680e12557e4")
            .unwrap().try_into().unwrap();
        let mut buf = [0;MAX_ADDR_LEN];
        let expected = "kaspa:qyp0r5mcq4rd5grj3652ra09u5dcgwqq9ntuswp247nama5quyj40eq03sc2dkx";
        assert_eq!(encode_address_str(&key,AddressType::P2PK_ECDSA,&mut buf),expected);
        assert_eq!(encode_network_address(&key,AddressType::P2PK_ECDSA,false,&mut buf),expected);
        assert_eq!(encode_network_address(&key,AddressType::P2PK_ECDSA,true,&mut buf).len(),73);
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
        let key: [u8;32] = spk.script[start..start+32].try_into().unwrap();
        let mut buf = [0; wallet::address::MAX_ADDR_LEN];
        wallet::address::encode_network_address(&key, kind, tx.funding_network == 2, &mut buf).to_string()
    }).collect();
    serde_json::json!({"network":tx.funding_network-1,"destinations":addresses})
}
