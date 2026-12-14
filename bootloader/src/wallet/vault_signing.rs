// Exact recognition of the generated covenant templates. Unknown or altered
// rules are rejected; this is not a general script interpreter.

pub struct ScriptSigner<'a> {
    pub key: [u8; 32],
    pub sequence: u64,
    pub locktime: u64,
    pub destination: Option<&'a [u8]>,
    pub delay_daa: u64,
    pub version: u8,
    pub maximum_fee: u64,
    approved: [Option<&'a [u8]>; 5],
    pending: Option<(&'a [u8], &'a [u8])>,
}

const COUNTS: &[u8] = &[0x51, 0xb3, 0x88, 0x51, 0xb4, 0x88, 0xb9, 0, 0x88];
const AUTH: &[u8] = &[0, 0xcb, 0x51, 0x88, 0, 0, 0xcc, 0, 0x88];
const LEGACY_FEE: &[u8] = &[
    0, 0xbe, 4, 0x80, 0x96, 0x98, 0, 0xa2, 0x69, 0, 0xc2, 0, 0xbe, 4, 0x80, 0x96, 0x98, 0, 0x94,
    0xa2, 0x69,
];
const CORRECTED_FEE: &[u8] = &[
    0, 0xc2, 0x51, 0xa2, 0x69, 0, 0xbe, 0, 0xc2, 0x94, 0x76, 0, 0xa2, 0x69, 4, 0x80, 0x96, 0x98, 0,
    0xa1, 0x69,
];
const CURRENT_FEE: &[u8] = &[
    0, 0xc2, 0x51, 0xa2, 0x69, 0, 0xbe, 0, 0xc2, 0x94, 0x76, 0, 0xa2, 0x69,
    4, 0x00, 0xca, 0x9a, 0x3b, 0xa1, 0x69,
];
type RuleResult<T> = Result<T, &'static str>;
struct Reader<'a> {
    script: &'a [u8],
    at: usize,
    maximum_fee: u64,
}
impl<'a> Reader<'a> {
    fn new(script: &'a [u8]) -> Self {
        Self { script, at: 0, maximum_fee: 10_000_000 }
    }
    fn take(&mut self, n: usize) -> RuleResult<&'a [u8]> {
        let bytes = self
            .script
            .get(self.at..self.at.checked_add(n).ok_or("Invalid rule length")?)
            .ok_or("Truncated vault rule")?;
        self.at += n;
        Ok(bytes)
    }
    fn starts(&self, expected: &[u8]) -> bool {
        self.script[self.at..].starts_with(expected)
    }
    fn expect(&mut self, expected: &[u8]) -> RuleResult<()> {
        if self.take(expected.len())? != expected {
            return Err("Unknown or altered vault rule");
        }
        Ok(())
    }
    fn data(&mut self) -> RuleResult<&'a [u8]> {
        let op = self.take(1)?[0];
        let n = match op {
            1..=75 => op as usize,
            0x4c => {
                let n = self.take(1)?[0] as usize;
                if n <= 75 {
                    return Err("Nonminimal data push");
                }
                n
            }
            0x4d => {
                let n = u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as usize;
                if n <= 255 {
                    return Err("Nonminimal data push");
                }
                n
            }
            _ => return Err("Expected canonical data push"),
        };
        self.take(n)
    }
    fn integer(&mut self) -> RuleResult<u64> {
        let op = self.take(1)?[0];
        if (0x51..=0x60).contains(&op) {
            return Ok((op - 0x50) as u64);
        }
        if !(1..=6).contains(&op) {
            return Err("Invalid positive DAA integer");
        }
        let bytes = self.take(op as usize)?;
        let last = bytes[bytes.len() - 1];
        if last & 0x80 != 0
            || (last & 0x7f == 0 && (bytes.len() == 1 || bytes[bytes.len() - 2] & 0x80 == 0))
            || (bytes.len() == 1 && bytes[0] <= 16)
        {
            return Err("Nonminimal or negative DAA integer");
        }
        let mut value = 0;
        for (i, b) in bytes.iter().enumerate() {
            value |= (*b as u64) << (8 * i);
        }
        if value == 0 {
            return Err("Zero DAA integer");
        }
        Ok(value)
    }
    fn fee(&mut self) -> RuleResult<bool> {
        if self.starts(CURRENT_FEE) {
            self.expect(CURRENT_FEE)?;
            self.maximum_fee = 1_000_000_000;
            return Ok(true);
        }
        let corrected = self.starts(CORRECTED_FEE);
        self.expect(if corrected { CORRECTED_FEE } else { LEGACY_FEE })?;
        self.maximum_fee = 10_000_000;
        Ok(corrected)
    }
    fn done(&self) -> RuleResult<()> {
        if self.at != self.script.len() {
            return Err("Unexpected trailing vault rules");
        }
        Ok(())
    }
}
fn valid_key(key: &[u8]) -> bool {
    if key.len() != 32 {
        return false;
    }
    let mut sec1 = [0u8; 33];
    sec1[0] = 2;
    sec1[1..].copy_from_slice(key);
    k256::PublicKey::from_sec1_bytes(&sec1).is_ok()
}
fn p2pk_destination(script: &[u8]) -> bool {
    script.len() == 36
        && script[..3] == [0, 0, 0x20]
        && script[35] == 0xac
        && valid_key(&script[3..35])
}
fn address<'a>(reader: &mut Reader<'a>) -> RuleResult<&'a [u8]> {
    let value = reader.data()?;
    if !p2pk_destination(value) {
        return Err("Invalid vault destination");
    }
    Ok(value)
}
fn prefix<'a>(reader: &mut Reader<'a>) -> RuleResult<(&'a [u8], Option<&'a [u8]>)> {
    let recovery = if reader.starts(&[0x63]) {
        reader.expect(&[0x63])?;
        let recovery = address(reader)?;
        reader.expect(&[0x7c, 0x78, 0x53, 1, 35, 0x7f, 0xad, 0x67])?;
        Some(recovery)
    } else {
        None
    };
    reader.expect(&[32])?;
    let owner = reader.take(32)?;
    reader.expect(&[0xad])?;
    if !valid_key(owner) {
        return Err("Invalid owner key");
    }
    if recovery.is_some_and(|r| &r[3..35] == owner) {
        return Err("Recovery key equals owner");
    }
    Ok((owner, recovery))
}
fn pending_suffix(reader: &mut Reader<'_>) -> RuleResult<(u64, bool, u64)> {
    let delay = reader.integer()?;
    if delay > u32::MAX as u64 {
        return Err("Invalid relative DAA delay");
    }
    reader.expect(&[0xb1, 0x68])?;
    reader.expect(COUNTS)?;
    reader.expect(AUTH)?;
    let corrected = reader.fee()?;
    reader.expect(&[0, 0xc3, 0x88, 0x51])?;
    reader.done()?;
    Ok((delay, corrected, reader.maximum_fee))
}

pub fn decode_script(script: &[u8], action: u8) -> RuleResult<ScriptSigner<'_>> {
    if script.len() > 520 {
        return Err("Vault redeem exceeds consensus push limit");
    }
    let mut r = Reader::new(script);
    let mut result = ScriptSigner {
        key: [0; 32],
        sequence: 0,
        locktime: 0,
        destination: None,
        delay_daa: 0,
        version: 0,
        maximum_fee: 0,
        approved: [None; 5],
        pending: None,
    };
    if action == 1 {
        let (owner, recovery) = prefix(&mut r)?;
        if recovery.is_some() {
            return Err("Unknown time-lock prefix");
        }
        let lock = r.integer()?;
        if lock >= 500_000_000_000 {
            return Err("Invalid absolute DAA lock");
        }
        r.expect(&[0xb0])?;
        if r.data()?.len() != 8 {
            return Err("Invalid time-lock nonce");
        }
        r.expect(&[0x75])?;
        r.expect(COUNTS)?;
        let corrected = r.fee()?;
        r.expect(&[0, 0xc3])?;
        let destination = address(&mut r)?;
        r.expect(&[0x88, 0x51])?;
        r.done()?;
        result.key = owner.try_into().unwrap();
        result.locktime = lock;
        result.destination = Some(destination);
        result.maximum_fee = r.maximum_fee;
        result.version = if r.maximum_fee == 1_000_000_000 { 3 } else if corrected { 2 } else { 1 };
        return Ok(result);
    }
    if !(2..=6).contains(&action) {
        return Err("Unsupported vault action");
    }
    let (owner, recovery) = prefix(&mut r)?;
    let (delay, corrected, maximum_fee) = if action == 5 || action == 6 {
        if recovery.is_none() {
            return Err("Unknown pending prefix");
        }
        let destination = address(&mut r)?;
        let values = pending_suffix(&mut r)?;
        if action == 5 {
            result.sequence = values.0;
            result.destination = Some(destination);
        }
        values
    } else {
        r.expect(&[0x63])?;
        let mut count = 0;
        while r.starts(&[0, 0xc3]) {
            if count == 5 {
                return Err("Too many approved addresses");
            }
            r.expect(&[0, 0xc3])?;
            let value = address(&mut r)?;
            if result.approved[..count].contains(&Some(value)) {
                return Err("Duplicate approved address");
            }
            result.approved[count] = Some(value);
            r.expect(&[0x87])?;
            if count > 0 {
                r.expect(&[0x9b])?;
            }
            count += 1;
        }
        if count == 0 {
            return Err("Missing approved addresses");
        }
        r.expect(&[0x69, 0, 0xc3, 0x67, 0x82, 1, 36, 0x88])?;
        let pending_prefix = r.data()?;
        let mut p = Reader::new(pending_prefix);
        let (pending_owner, pending_recovery) = prefix(&mut p)?;
        p.done()?;
        if pending_owner != owner
            || pending_recovery.is_none()
            || (recovery.is_some() && recovery != pending_recovery)
        {
            return Err("Pending signer rules differ");
        }
        r.expect(&[0x7c, 1, 36, 0x7c, 0x7e, 0x7e])?;
        let suffix = r.data()?;
        let (delay, pending_corrected, pending_maximum_fee) = pending_suffix(&mut Reader::new(suffix))?;
        r.expect(&[
            0x7e, 0xaa, 4, 0, 0, 0xaa, 0x20, 0x7c, 0x7e, 1, 0x87, 0x7e, 0x68,
        ])?;
        if recovery.is_some() {
            r.expect(&[0x68])?;
        }
        r.expect(COUNTS)?;
        r.expect(AUTH)?;
        let corrected = r.fee()?;
        r.expect(&[0, 0xc3, 0x88, 0x51])?;
        r.done()?;
        if r.maximum_fee != pending_maximum_fee
            || corrected != pending_corrected
            || (corrected && recovery.is_none())
            || (corrected && result.approved.contains(&pending_recovery))
        {
            return Err("Inconsistent vault policy");
        }
        result.pending = Some((pending_prefix, suffix));
        (delay, corrected, r.maximum_fee)
    };
    result.delay_daa = delay;
    result.maximum_fee = maximum_fee;
    result.version = if maximum_fee == 1_000_000_000 { 4 } else if corrected { 3 } else { 2 };
    if action == 4 || action == 6 {
        let recovery = recovery.ok_or("Immediate recovery is absent from this legacy vault")?;
        result.key = recovery[3..35].try_into().unwrap();
        result.destination = Some(recovery);
    } else {
        result.key = owner.try_into().unwrap();
    }
    Ok(result)
}

pub fn check_output(
    signer: &ScriptSigner<'_>,
    action: u8,
    output: &[u8],
    pending_destination: Option<&[u8]>,
) -> bool {
    if action != 3 && pending_destination.is_some() {
        return false;
    }
    if action == 2 {
        return signer.approved.iter().flatten().any(|a| &a[2..] == output);
    }
    if action == 3 {
        let Some(destination) = pending_destination.filter(|s| p2pk_destination(s)) else {
            return false;
        };
        let Some((prefix, suffix)) = signer.pending else {
            return false;
        };
        let hash = pending_hash(prefix, destination, suffix);
        return output.len() == 35
            && output[..2] == [0xaa, 0x20]
            && output[34] == 0x87
            && output[2..34] == hash[..];
    }
    signer.destination.is_some_and(|d| &d[2..] == output)
}
use super::{
    bip32,
    pskt::PsktError,
    sighash,
    transaction::{SigHashType, Transaction},
};
use blake2::{digest::consts::U32, Blake2b, Digest};

fn pending_hash(prefix: &[u8], destination: &[u8], suffix: &[u8]) -> [u8; 32] {
    let mut digest = Blake2b::<U32>::new();
    digest.update(prefix);
    digest.update([36]);
    digest.update(destination);
    digest.update(suffix);
    digest.finalize().into()
}

pub(super) fn validate_request(tx: &Transaction) -> Result<[u8; 32], PsktError> {
    let fail = PsktError::InvalidVaultSigningContext;
    if tx.version != 1
        || tx.num_inputs != 1
        || tx.num_outputs != 1
        || tx.subnetwork_id != [0; 20]
        || tx.gas != 0
        || tx.payload_len != 0
        || tx.has_stealth_tweak
    {
        return Err(fail);
    }
    let input = &tx.inputs[0];
    if input.vault_signing_action == 0
        || input.vault_signing_network > 1
        || input.vault_signing_chain > 1
        || input.vault_signing_index >= 0x8000_0000
        || input.sig_op_count != 1
    {
        return Err(fail);
    }
    let redeem = tx.redeem_bytes(0);
    let signer = decode_script(redeem, input.vault_signing_action).map_err(|_| fail)?;
    let spk = &input.utxo_entry.script_public_key;
    let hash = Blake2b::<U32>::digest(redeem);
    if spk.version != 0
        || spk.script_len != 35
        || spk.script[0..2] != [0xaa, 0x20]
        || spk.script[34] != 0x87
        || spk.script[2..34] != hash[..]
    {
        return Err(fail);
    }
    if input.sequence != signer.sequence || tx.locktime != signer.locktime {
        return Err(fail);
    }
    let output = &tx.outputs[0];
    let fee = input
        .utxo_entry
        .amount
        .checked_sub(output.value)
        .ok_or(fail)?;
    if output.value == 0 || fee == 0 || fee > signer.maximum_fee {
        return Err(fail);
    }
    let legacy = signer.version
        == if input.vault_signing_action == 1 {
            1
        } else {
            2
        };
    if input.utxo_entry.amount > i64::MAX as u64
        || output.value > i64::MAX as u64
        || (legacy && input.utxo_entry.amount < 10_000_000)
        || (legacy && input.vault_signing_action == 3 && output.value < 10_000_000)
    {
        return Err(fail);
    }

    if input.vault_signing_action == 1 {
        if output.has_covenant {
            return Err(fail);
        }
    } else if !output.has_covenant || output.covenant_auth_input != 0 {
        return Err(fail);
    }
    let pending_destination = if input.vault_signing_action == 3 {
        Some(input.vault_signing_destination.as_slice())
    } else {
        if input.vault_signing_destination != [0; 36] {
            return Err(fail);
        }
        None
    };
    if output.script_public_key.version != 0
        || !check_output(
            &signer,
            input.vault_signing_action,
            output.script_public_key.script_bytes(),
            pending_destination,
        )
    {
        return Err(fail);
    }
    Ok(signer.key)
}

pub(super) fn sign(
    tx: &mut Transaction,
    seeds: &[([u8; 64], bool)],
    active: Option<usize>,
    mode: SigHashType,
) -> Result<usize, PsktError> {
    let expected = validate_request(tx)?;
    if mode.to_byte() != 1
        || tx.inputs[0].sig_count != 0
        || tx.inputs[0].sig_len != 0
        || tx.inputs[0].incoming_partial_sigs_count != 0
    {
        return Err(PsktError::InvalidVaultSigningContext);
    }
    let (seed, loaded) = seeds
        .get(active.ok_or(PsktError::InvalidVaultSigningContext)?)
        .ok_or(PsktError::InvalidVaultSigningContext)?;
    if !*loaded {
        return Err(PsktError::InvalidVaultSigningContext);
    }
    // Use the existing account and child derivation primitives unchanged.
    let account =
        bip32::derive_account_key(seed).map_err(|_| PsktError::AccountDerivationFailed)?;
    let chain = bip32::derive_child(&account, tx.inputs[0].vault_signing_chain as u32)
        .map_err(|_| PsktError::InputKeyDerivationFailed(0))?;
    let key = bip32::derive_child(&chain, tx.inputs[0].vault_signing_index)
        .map_err(|_| PsktError::InputKeyDerivationFailed(0))?;
    let public = key
        .public_key_compressed()
        .map_err(|_| PsktError::InputKeyDerivationFailed(0))?;
    if public[1..33] != expected {
        return Err(PsktError::InputDerivationMismatch(0));
    }
    let signature = sighash::sign_input(tx, 0, key.private_key_bytes(), mode)
        .map_err(|_| PsktError::InputSignatureFailed(0))?;
    let input = &mut tx.inputs[0];
    input.signature = signature.bytes;
    input.sig_len = 64;
    input.sighash_type = 1;
    input.sigs[0].signature = signature.bytes;
    input.sigs[0].sighash_type = 1;
    input.sigs[0].pubkey_pos = 0;
    input.sigs[0].present = true;
    input.sigs[0].pubkey_compressed = public;
    input.sig_count = 1;
    Ok(1)
}

/// Review facts are derived from the fully recognized script and checked output.
pub(crate) struct VaultReview {
    pub action: &'static str,
    pub daa: u64,
    pub absolute: bool,
    pub version: u8,
    pub network: u8,
    pub recovery: bool,
    pub destination: [u8; 36],
}
pub(crate) fn review(tx: &Transaction) -> Result<VaultReview, PsktError> {
    validate_request(tx)?;
    let input = &tx.inputs[0];
    let signer = decode_script(tx.redeem_bytes(0), input.vault_signing_action)
        .map_err(|_| PsktError::InvalidVaultSigningContext)?;
    let mut destination = [0u8; 36];
    if input.vault_signing_action == 3 {
        destination = input.vault_signing_destination;
    } else {
        destination[2..].copy_from_slice(tx.outputs[0].script_public_key.script_bytes());
    }
    Ok(VaultReview {
        action: match input.vault_signing_action {
            1 => "Time-lock claim",
            2 => "Approved withdrawal",
            3 => "Start security delay",
            4 | 6 => "Recover funds",
            5 => "Complete withdrawal",
            _ => return Err(PsktError::InvalidVaultSigningContext),
        },
        daa: if input.vault_signing_action == 1 {
            signer.locktime
        } else {
            signer.delay_daa
        },
        absolute: input.vault_signing_action == 1,
        version: signer.version,
        network: input.vault_signing_network,
        recovery: input.vault_signing_action == 4 || input.vault_signing_action == 6,
        destination,
    })
}

/// Prevent legacy requests from bypassing known-vault review. Binding every
/// P2SH redeem first prevents substitution of an unrecognized fake script.
pub(super) fn validate_legacy_inputs(tx: &Transaction) -> Result<(), PsktError> {
    for i in 0..tx.num_inputs {
        if tx.inputs[i].vault_signing_action != 0 {
            return Err(PsktError::VaultSigningContextRequired);
        }
        let spk = &tx.inputs[i].utxo_entry.script_public_key;
        if spk.version == 0
            && spk.script_len == 35
            && spk.script[..2] == [0xaa, 32]
            && spk.script[34] == 0x87
        {
            let redeem = tx.redeem_bytes(i);
            if redeem.is_empty() || Blake2b::<U32>::digest(redeem)[..] != spk.script[2..34] {
                return Err(PsktError::InvalidVaultSigningContext);
            }
            if [1, 2, 5]
                .iter()
                .any(|action| decode_script(redeem, *action).is_ok())
            {
                return Err(PsktError::VaultSigningContextRequired);
            }
        }
    }
    Ok(())
}
