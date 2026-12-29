//! Offline test driver. It signs only requests supplied on stdin and uses
//! two hard-coded, published BIP39 test vectors; it cannot load user seeds.
use kassigner_vault_host::wallet;
use serde_json::{json, Value};
use std::io::{self, Read};
fn seed(phrase: &str) -> [u8; 64] {
    let words: Vec<_> = phrase.split_whitespace().collect();
    assert_eq!(words.len(), 12);
    let indices = core::array::from_fn(|i| {
        wallet::bip39_wordlist::WORDLIST
            .iter()
            .position(|w| *w == words[i])
            .unwrap() as u16
    });
    wallet::bip39::seed_from_mnemonic_12(&wallet::bip39::Mnemonic12 { indices }, "").bytes
}
fn main() {
    let mut text = String::new();
    io::stdin().read_to_string(&mut text).unwrap();
    let cases: Vec<Value> = serde_json::from_str(&text).unwrap();
    let seeds = [(seed("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"), true),
        (seed("legal winner thank year wave sausage worth useful legal winner thank yellow"), true)];
    let mut results = Vec::new();
    for case in cases {
        let result = (|| -> Result<(String, Option<Value>), String> {
            let request = hex::decode(case["relay"].as_str().ok_or("Missing relay")?)
                .map_err(|e| e.to_string())?;
            let mut tx = Box::new(wallet::transaction::Transaction::new());
            match request.get(4) {
                Some(2 | 3 | 5 | 6 | 7 | 8) => wallet::pskt::parse_signed_pskt_v2(&request, &mut tx),
                _ => wallet::pskt::parse_pskt(&request, &mut tx),
            }
            .map_err(|e| format!("parse: {e:?}"))?;
            let review = if tx.inputs[0].vault_signing_action != 0 {
                Some(kassigner_vault_host::vault_review(&tx)?)
            } else if tx.funding_network != 0 {
                Some(kassigner_vault_host::funding_review(&tx))
            } else {
                None
            };
            if case["strip_context"].as_bool() == Some(true) {
                let input = &mut tx.inputs[0];
                input.vault_signing_action = 0;
                input.vault_signing_chain = 0;
                input.vault_signing_index = 0;
                input.vault_signing_network = 0;
                input.vault_signing_destination = [0; 36];
            }
            let active = case["active"].as_u64().map(|v| v as usize);
            if case["api"].as_str() == Some("response") {
                wallet::pskt::sign_transaction(&tx, &[0; 32], wallet::transaction::SigHashType::All)
                    .map(|_| 0)
            } else if case["api"].as_str() == Some("raw") {
                wallet::pskt::sign_transaction_in_place(
                    &mut tx,
                    &[0; 32],
                    wallet::transaction::SigHashType::All,
                )
            } else if tx.kip22 {
                let slot = active.ok_or("Missing active seed")?;
                wallet::pskt::sign_transaction_multi_addr(
                    &mut tx,
                    &seeds[slot].0,
                    wallet::transaction::SigHashType::All,
                )
            } else if case["api"].as_str() == Some("multiaddr") {
                wallet::pskt::sign_transaction_multi_addr(
                    &mut tx,
                    &seeds[0].0,
                    wallet::transaction::SigHashType::All,
                )
            } else if request.get(4) == Some(&4) {
                let slot = active.ok_or("Missing active seed")?;
                wallet::pskt::sign_transaction_multi_addr(
                    &mut tx,
                    &seeds[slot].0,
                    wallet::transaction::SigHashType::All,
                )
            } else {
                wallet::pskt::sign_transaction_multisig(
                    &mut tx,
                    &seeds,
                    wallet::transaction::SigHashType::All,
                    active,
                )
            }
            .map_err(|e| format!("sign: {e:?}"))?;
            let mut bytes = [0u8; 4096];
            let size = if tx.inputs[0].redeem_script_len != 0 {
                wallet::pskt::serialize_signed_pskt_v2(&tx, &mut bytes)
            } else {
                wallet::pskt::serialize_signed_pskt(&tx, &mut bytes)
            }
            .map_err(|e| format!("serialize: {e:?}"))?;
            Ok((hex::encode(&bytes[..size]), review))
        })();
        results.push(match result {
            Ok((signed, review)) => json!({"id":case["id"], "signed":signed,"review":review}),
            Err(error) => json!({"id":case["id"], "error":error}),
        });
    }
    println!("{}", serde_json::to_string(&results).unwrap());
}
