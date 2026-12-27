//! ACPI 6.6 sections 5.2, 16 and 20. Only fixed System I/O registers
//! and static root sleep packages are supported. No AML is executed.
const HEADER: usize = 36;
const MAX_TABLE: usize = 1024 * 1024;
const RESET_REG_SUP: u32 = 1 << 10;
const HW_REDUCED_ACPI: u32 = 1 << 20;

#[derive(Debug, PartialEq, Eq)]
pub struct Registers {
    pub reset: Option<(u16, u8)>,
    pub sleep: Option<(u16, u8)>,
    pub suspend: Option<Suspend>,
    pub low_power_s0: bool,
}

/// Firmware inventory only. A valid vector slot is not an installed resume path.
#[derive(Debug, PartialEq, Eq)]
pub struct Suspend {
    pub port: u16,
    pub sleep_type: u8,
    pub facs: u64,
}

fn dword(bytes: &[u8], start: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(start..start + 4)?.try_into().ok()?,
    ))
}

fn qword(bytes: &[u8], start: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(start..start + 8)?.try_into().ok()?,
    ))
}

fn valid(bytes: &[u8]) -> bool {
    bytes.iter().copied().fold(0u8, u8::wrapping_add) == 0
}

fn table<'a>(
    read: &impl Fn(u64, usize) -> Option<&'a [u8]>,
    address: u64,
    signature: &[u8; 4],
) -> Option<&'a [u8]> {
    let header = read(address, HEADER)?;
    let size = dword(header, 4)? as usize;
    if !header.starts_with(signature) || !(HEADER..=MAX_TABLE).contains(&size) {
        return None;
    }
    let bytes = read(address, size)?;
    valid(bytes).then_some(bytes)
}

pub fn discover<'a>(
    rsdp: u64,
    read: impl Fn(u64, usize) -> Option<&'a [u8]>,
    preserved: impl Fn(u64, usize) -> bool,
) -> Option<Registers> {
    let root = read(rsdp, 36)?;
    if !root.starts_with(b"RSD PTR ")
        || root[15] < 2
        || dword(root, 20)? != 36
        || !valid(&root[..20])
        || !valid(root)
    {
        return None;
    }
    let entries = &table(&read, qword(root, 24)?, b"XSDT")?[HEADER..];
    if entries.len() % 8 != 0 || entries.len() > 4096 * 8 {
        return None;
    }
    let mut fadt = None;
    for slot in entries.chunks_exact(8) {
        let address = qword(slot, 0)?;
        if read(address, 4)? == b"FACP" {
            if fadt.is_some() {
                return None;
            }
            fadt = Some(table(&read, address, b"FACP")?);
        }
    }
    let fadt = fadt?;
    let flags = dword(fadt, 112)?;
    let reset = if flags & RESET_REG_SUP != 0 && fadt[8] >= 2 {
        gas(fadt, 116, 1).zip(fadt.get(128).copied())
    } else {
        None
    };
    let low_power_s0 = flags & (1 << 21) != 0;
    let pm1 = (flags & HW_REDUCED_ACPI == 0)
        .then(|| sleep_register(fadt, &read))
        .flatten();
    let sleep = pm1.and_then(|(port, aml)| Some((port, sleep_type(aml, b"_S5_")?)));
    let suspend = pm1.and_then(|(port, aml)| {
        let sleep_type = sleep_type(aml, b"_S3_")?;
        // Require a known, distinct shutdown type to rule out an ambiguous power-off.
        if sleep?.1 == sleep_type {
            return None;
        }
        let facs = firmware_control(fadt, &read, preserved)?;
        Some(Suspend {
            port,
            sleep_type,
            facs,
        })
    });
    if reset.is_none() && sleep.is_none() && suspend.is_none() && !low_power_s0 {
        return None;
    }
    if let (Some((reset, _)), Some((sleep, _))) = (reset, pm1) {
        if (sleep..=sleep + 1).contains(&reset) {
            return None;
        }
    }
    Some(Registers {
        reset,
        sleep,
        suspend,
        low_power_s0,
    })
}

// FACS is shared firmware state, without an SDT header or checksum.
// It must survive suspend in ACPI NVS, never reclaimable table storage.
fn firmware_control<'a>(
    fadt: &[u8],
    read: &impl Fn(u64, usize) -> Option<&'a [u8]>,
    preserved: impl Fn(u64, usize) -> bool,
) -> Option<u64> {
    let extended = qword(fadt, 132).unwrap_or(0);
    let address = if extended != 0 {
        extended
    } else {
        u64::from(dword(fadt, 36)?)
    };
    if address == 0 || address % 64 != 0 {
        return None;
    }
    let header = read(address, 8)?;
    let len = dword(header, 4)? as usize;
    if !header.starts_with(b"FACS")
        || !(64..=MAX_TABLE).contains(&len)
        || address.checked_add(len as u64).is_none()
        || !preserved(address, len)
    {
        return None;
    }
    read(address, len)?;
    Some(address)
}

// Generic Address Structure: System I/O, one full register, implicit or
// exact access width, no truncation of memory addresses into port numbers.
fn gas(bytes: &[u8], offset: usize, width: u8) -> Option<u16> {
    let reg = bytes.get(offset..offset + 12)?;
    let port = u16::try_from(qword(reg, 4)?).ok()?;
    (reg[0] == 1
        && reg[1] == width * 8
        && reg[2] == 0
        && (reg[3] == 0 || reg[3] == width)
        && port != 0
        && port % u16::from(width) == 0)
        .then_some(port)
}

fn sleep_register<'a>(
    fadt: &[u8],
    read: &impl Fn(u64, usize) -> Option<&'a [u8]>,
) -> Option<(u16, &'a [u8])> {
    // Do not attempt a partial shutdown on systems requiring both PM1 blocks.
    if fadt[89] != 2 || dword(fadt, 68)? != 0 || qword(fadt, 188).unwrap_or(0) != 0 {
        return None;
    }
    let legacy = u16::try_from(dword(fadt, 64)?).ok()?;
    let port = if qword(fadt, 176).unwrap_or(0) != 0 {
        let port = gas(fadt, 172, 2)?;
        if legacy != 0 && port != legacy {
            return None;
        }
        port
    } else {
        if legacy == 0 || legacy % 2 != 0 {
            return None;
        }
        legacy
    };
    let mut address = qword(fadt, 140).unwrap_or(0);
    if address == 0 {
        address = dword(fadt, 40)? as u64;
    }
    let dsdt = table(read, address, b"DSDT")?;
    Some((port, &dsdt[HEADER..]))
}

fn take<'a>(input: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, rest) = input.split_at_checked(n)?;
    *input = rest;
    Some(head)
}

// AML PkgLength includes the length field itself, but excludes the opcode.
fn package<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let lead = take(input, 1)?[0];
    let count = usize::from(lead >> 6);
    let mut length = usize::from(lead & 0x3f);
    if count != 0 {
        if length > 0xf {
            return None;
        }
        for (i, byte) in take(input, count)?.iter().enumerate() {
            length |= usize::from(*byte) << (4 + 8 * i);
        }
    }
    take(input, length.checked_sub(count + 1)?)
}

fn integer(input: &mut &[u8]) -> Option<u64> {
    match take(input, 1)?[0] {
        value @ (0 | 1) => Some(value.into()),
        0x0a => Some(take(input, 1)?[0].into()),
        0x0b => Some(u16::from_le_bytes(take(input, 2)?.try_into().ok()?).into()),
        0x0c => Some(dword(take(input, 4)?, 0)?.into()),
        0x0e => qword(take(input, 8)?, 0),
        _ => None,
    }
}

fn sleep_type(aml: &[u8], target: &[u8; 4]) -> Option<u8> {
    let mut found = None;
    scan_root(aml, target, &mut found, 0)?;
    found
}

// Walk object boundaries instead of matching bytes in method bodies, strings
// or buffers. Reject unknown root expressions and duplicate declarations.
fn scan_root(mut aml: &[u8], target: &[u8; 4], found: &mut Option<u8>, depth: usize) -> Option<()> {
    if depth > 8 {
        return None;
    }
    while !aml.is_empty() {
        match take(&mut aml, 1)?[0] {
            0x10 => {
                let scope = package(&mut aml)?;
                if let Some(root) = scope.strip_prefix(b"\x5c\x00") {
                    scan_root(root, target, found, depth + 1)?;
                }
            }
            0x08 => {
                if let Some(tail) = aml.strip_prefix(b"\x5c") {
                    aml = tail;
                }
                let name = take(&mut aml, 4)?;
                if !name
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
                {
                    return None;
                }
                if name == target {
                    if found.is_some() || take(&mut aml, 1)?[0] != 0x12 {
                        return None;
                    }
                    let mut pkg = package(&mut aml)?;
                    if take(&mut pkg, 1)?[0] != 4 {
                        return None;
                    }
                    let a = integer(&mut pkg)?;
                    let b = integer(&mut pkg)?;
                    if a > 7
                        || b > 7
                        || integer(&mut pkg)? != 0
                        || integer(&mut pkg)? != 0
                        || !pkg.is_empty()
                    {
                        return None;
                    }
                    *found = Some(a as u8);
                } else {
                    match *aml.first()? {
                        0x11..=0x13 => {
                            take(&mut aml, 1)?;
                            package(&mut aml)?;
                        }
                        0x0d => {
                            let len = aml.iter().position(|b| *b == 0)?;
                            take(&mut aml, len + 1)?;
                        }
                        _ => {
                            integer(&mut aml)?;
                        }
                    }
                }
            }
            0x14 => {
                package(&mut aml)?;
            }
            0x5b => match take(&mut aml, 1)?[0] {
                // OpRegion(NameSeg, RegionSpace, RegionOffset, RegionLen).
                // Consume only constant operands. Never evaluate AML or access
                // the described region while walking the root namespace.
                0x80 => {
                    let name = take(&mut aml, 4)?;
                    if name == target
                        || name[0].is_ascii_digit()
                        || !name
                            .iter()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
                    {
                        return None;
                    }
                    take(&mut aml, 1)?;
                    integer(&mut aml)?;
                    integer(&mut aml)?;
                }
                0x81..=0x87 => {
                    package(&mut aml)?;
                }
                _ => return None,
            },
            0xa3 => {}
            _ => return None,
        }
    }
    Some(())
}
