// KasSigner — Air-gapped offline signing device for Kaspa
// Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
// License: GPL-3.0

//! KSPT v2/v3 extension records shared with the companion app.
//! Keep all bytes of the authorizer and covenant ID: they are signed data.

pub(super) fn covenant_binding(output_index: u8, authorizing_input: u16, id: &[u8; 32]) -> [u8; 36] {
    let mut record = [0u8; 36];
    record[0] = 0x43;
    record[1] = output_index;
    record[2..4].copy_from_slice(&authorizing_input.to_le_bytes());
    record[4..].copy_from_slice(id);
    record
}

pub(super) fn stealth_tweak(tweak: &[u8; 32]) -> [u8; 33] {
    let mut record = [0u8; 33];
    record[0] = 0x53;
    record[1..].copy_from_slice(tweak);
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covenant_record_matches_companion_wire_vector() {
        let id = core::array::from_fn(|i| i as u8);
        let record = covenant_binding(7, 0x1234, &id);
        assert_eq!(&record[..4], &[0x43, 7, 0x34, 0x12]);
        assert_eq!(&record[4..], &(0u8..32).collect::<Vec<_>>());
    }

    #[test]
    fn high_authorizer_bits_and_zero_bytes_survive_encoding() {
        let record = covenant_binding(0, u16::MAX, &[0u8; 32]);
        assert_eq!(&record[..4], &[0x43, 0, 0xff, 0xff]);
        assert_eq!(&record[4..], &[0u8; 32]);
    }

    #[test]
    fn stealth_and_covenant_records_remain_distinct_and_ordered() {
        let stealth = stealth_tweak(&[0x43; 32]);
        let covenant = covenant_binding(0, 0, &[0x53; 32]);
        let mut trailer = Vec::new();
        trailer.extend_from_slice(&stealth);
        trailer.extend_from_slice(&covenant);
        assert_eq!(trailer.len(), 69);
        assert_eq!(trailer[0], 0x53);
        assert_eq!(trailer[33], 0x43);
        assert_eq!(&trailer[1..33], &[0x43; 32]);
        assert_eq!(&trailer[37..], &[0x53; 32]);
    }
}
