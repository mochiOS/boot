#[path = "../../../src/acpi_power.rs"]
mod acpi_power;
use acpi_power::{discover, Registers};

const RSDP: usize = 0x10;
const XSDT: usize = 0x40;
const FADT: usize = 0x80;
const DSDT: usize = 0x180;
const NAME: &[u8] = b"\x08_S5_\x12\x06\x04\x00\x00\x00\x00";

fn checksum(table: &mut [u8], index: usize) {
    table[index] = 0;
    table[index] = table.iter().fold(0u8, |sum, b| sum.wrapping_sub(*b));
}

fn sdt(table: &mut [u8], signature: &[u8; 4]) {
    let len = table.len() as u32;
    table[..4].copy_from_slice(signature);
    table[4..8].copy_from_slice(&len.to_le_bytes());
    table[8] = 3;
    checksum(table, 9);
}

fn firmware(aml: &[u8]) -> Vec<u8> {
    let mut data = vec![0; DSDT + 36 + aml.len()];
    let rsdp = &mut data[RSDP..RSDP + 36];
    rsdp[..8].copy_from_slice(b"RSD PTR ");
    rsdp[15] = 2;
    rsdp[20] = 36;
    rsdp[24] = XSDT as u8;
    checksum(&mut rsdp[..20], 8);
    checksum(rsdp, 32);
    data[XSDT + 36] = FADT as u8;
    sdt(&mut data[XSDT..XSDT + 44], b"XSDT");
    let fadt = &mut data[FADT..FADT + 244];
    fadt[140..148].copy_from_slice(&(DSDT as u64).to_le_bytes());
    fadt[89] = 2;
    fadt[113] = 4;
    fadt[116..122].copy_from_slice(&[1, 8, 0, 1, 0x31, 0x06]);
    fadt[128] = 6;
    fadt[172..178].copy_from_slice(&[1, 16, 0, 2, 0x42, 0x08]);
    sdt(fadt, b"FACP");
    data[DSDT + 36..].copy_from_slice(aml);
    sdt(&mut data[DSDT..], b"DSDT");
    data
}

fn parse(data: &[u8]) -> Option<Registers> {
    discover(
        RSDP as u64,
        |addr, len| {
            let start = usize::try_from(addr).ok()?;
            data.get(start..start.checked_add(len)?)
        },
        |a, n| a == FACS as u64 && n == 64,
    )
}

#[test]
fn recognizes_root_scope_with_zero_type_and_explicit_nonzero_type() {
    let mut aml = b"\x10\x0f\x5c\x00".to_vec();
    aml.extend_from_slice(NAME);
    let registers = parse(&firmware(&aml)).unwrap();
    assert_eq!(registers.reset, Some((0x631, 6)));
    assert_eq!(registers.sleep, Some((0x842, 0)));
    let explicit = b"\x08\x5c_S5_\x12\x07\x04\x0a\x05\x00\x00\x00";
    assert_eq!(parse(&firmware(explicit)).unwrap().sleep, Some((0x842, 5)));
}

#[test]
fn rejects_bad_checksums_truncation_and_out_of_range_tables() {
    let data = firmware(NAME);
    for pos in [RSDP + 8, RSDP + 32, XSDT + 9, FADT + 9] {
        let mut bad = data.clone();
        bad[pos] ^= 1;
        assert_eq!(parse(&bad), None);
    }
    for len in 0..data.len() {
        assert!(parse(&data[..len]).and_then(|p| p.sleep).is_none());
    }
    let mut bad = data.clone();
    bad[XSDT + 36..XSDT + 44].fill(0xff);
    checksum(&mut bad[XSDT..XSDT + 44], 9);
    assert_eq!(parse(&bad), None);
    let mut bad = data;
    bad[DSDT + 9] ^= 1;
    assert_eq!(parse(&bad).unwrap().sleep, None);
}

#[test]
fn unsupported_registers_do_not_fall_back_to_arbitrary_io_ports() {
    for (offset, value) in [
        (172, 0),
        (173, 8),
        (174, 1),
        (175, 3),
        (176, 1),
        (178, 1),
        (68, 1),
        (188, 1),
        (114, 16),
    ] {
        let mut data = firmware(NAME);
        data[FADT + offset] = value;
        checksum(&mut data[FADT..FADT + 244], 9);
        assert_eq!(parse(&data).unwrap().sleep, None);
    }
    for (offset, value) in [(116, 0), (117, 16), (118, 1), (119, 2), (122, 1), (113, 0)] {
        let mut data = firmware(NAME);
        data[FADT + offset] = value;
        checksum(&mut data[FADT..FADT + 244], 9);
        assert_eq!(parse(&data).unwrap().reset, None);
    }
}

#[test]
fn refuses_ambiguous_dynamic_and_embedded_packages() {
    let buffer = [b"\x08DATA\x11\x0f\x0a\x0c".as_slice(), NAME].concat();
    let method = [b"\x14\x12TEST\x00".as_slice(), NAME].concat();
    let scope = [b"\x10\x11_SB_".as_slice(), NAME].concat();
    let duplicate = [NAME, NAME].concat();
    for aml in [
        buffer.as_slice(),
        &method,
        &scope,
        &duplicate,
        b"\x08_S5_\x12\x07\x04\x0a\x08\x00\x00\x00",
        b"\x08_S5_\x12\x00",
        b"\x08_S5_\x12\x06\x04FOO_",
    ] {
        assert_eq!(parse(&firmware(aml)).unwrap().sleep, None);
    }
}

#[test]
fn root_scope_accepts_fixed_regions_but_never_evaluates_offsets() {
    let region = b"\x10\x0e\x5c\x00\x5b\x80TEST\x01\x0b\x02\x04\x01";
    let aml = [region.as_slice(), NAME].concat();
    assert_eq!(
        parse(&firmware(&aml)).unwrap().sleep,
        parse(&firmware(NAME)).unwrap().sleep
    );
    for bad in [
        b"\x5b\x80TEST\x01OFFS\x01",
        b"\x5b\x80_S5_\x01\x0b\x02\x04\x01".as_slice(),
    ] {
        let aml = [bad, NAME].concat();
        assert_eq!(parse(&firmware(&aml)).unwrap().sleep, None);
    }
}

const S3: &[u8] = b"\x08_S3_\x12\x06\x04\x01\x01\x00\x00";
const FACS: usize = 0x400;

fn with_facs(aml: &[u8], extended: bool) -> Vec<u8> {
    let mut data = firmware(aml);
    data.resize(FACS + 64, 0);
    let fadt = &mut data[FADT..FADT + 244];
    if extended {
        fadt[132..140].copy_from_slice(&(FACS as u64).to_le_bytes());
    } else {
        fadt[36..40].copy_from_slice(&(FACS as u32).to_le_bytes());
    }
    checksum(fadt, 9);
    data[FACS..FACS + 4].copy_from_slice(b"FACS");
    data[FACS + 4] = 64;
    data
}

#[test]
fn independent_sleep_types_require_preserved_firmware_storage() {
    for extended in [false, true] {
        let aml = [S3, NAME].concat();
        let data = with_facs(&aml, extended);
        let power = parse(&data).unwrap();
        assert_eq!(power.sleep, Some((0x842, 0)));
        let suspend = power.suspend.unwrap();
        assert_eq!(
            (suspend.port, suspend.sleep_type, suspend.facs),
            (0x842, 1, FACS as u64)
        );
        let denied = discover(
            RSDP as u64,
            |a, n| data.get(a as usize..a as usize + n),
            |_, _| false,
        )
        .unwrap();
        assert_eq!(denied.suspend, None);
        assert_eq!(denied.sleep, power.sleep);
        for end in FACS..data.len() {
            assert_eq!(parse(&data[..end]).unwrap().suspend, None);
        }
        for (offset, value) in [(0, 0), (4, 63), (4, 65)] {
            let mut broken = data.clone();
            broken[FACS + offset] = value;
            assert_eq!(parse(&broken).unwrap().suspend, None);
        }
    }
}

#[test]
fn suspend_is_not_inferred_from_shutdown_or_ambiguous_aml() {
    for aml in [
        NAME.to_vec(),
        [S3, S3, NAME].concat(),
        [b"\x08_S3_\x12\x06\x04\x00\x00\x00\x00".as_slice(), NAME].concat(),
        [b"\x10\x11_SB_".as_slice(), S3, NAME].concat(),
    ] {
        let power = parse(&with_facs(&aml, false)).unwrap();
        assert_eq!(power.suspend, None);
        assert_eq!(power.sleep, Some((0x842, 0)));
    }
    let ambiguous = with_facs(&[S3, NAME, NAME].concat(), false);
    let power = parse(&ambiguous).unwrap();
    assert_eq!((power.sleep, power.suspend), (None, None));
    let mut data = with_facs(&[S3, NAME].concat(), true);
    data[FADT + 132] = 1;
    checksum(&mut data[FADT..FADT + 244], 9);
    assert_eq!(parse(&data).unwrap().suspend, None);
}

#[test]
fn low_power_idle_is_independent_of_fixed_registers() {
    let mut data = firmware(NAME);
    let fadt = &mut data[FADT..FADT + 244];
    fadt[112..116].copy_from_slice(&((1u32 << 21) | (1 << 20)).to_le_bytes());
    checksum(fadt, 9);
    let power = parse(&data).unwrap();
    assert!(power.low_power_s0);
    assert_eq!((power.suspend, power.sleep, power.reset), (None, None, None));
    assert!(!parse(&firmware(NAME)).unwrap().low_power_s0);
}
