// SPDX-License-Identifier: GPL-2.0-or-later

use crate::hash;

pub const LOADER_SIZE: usize = 0x20_0000;
pub const PEB_SIZE: usize = 0x2_0000;
pub const PAGE_SIZE: usize = 0x800;

pub const UENV_MAGIC: u32 = 0x7545_6e76;
pub const UENV_ENV_SIZE: usize = 0x4000;
pub const UENV_HEADER_SIZE: usize = 12;
pub const UENV_DATA_SIZE: usize = UENV_ENV_SIZE - 4; // 16380 bytes covered by CRC32
pub const UENV_RECORD_SIZE: usize = UENV_HEADER_SIZE + UENV_DATA_SIZE; // 0x4008 = 16392 bytes
pub const UENV_MAX_ACTIVE_BYTES: usize = 8184; // strict `< 8184` so stock U-Boot 16K->8K resize never truncates

pub const PEB2_OFFSET: usize = 0x04_0000;
pub const PEB5_OFFSET: usize = 0x0a_0000;
pub const UENV0_OFFSET: usize = 0x04_0000;
pub const UENV1_OFFSET: usize = 0x0a_f000;
pub const UENV1_REL_IN_PEB5: usize = UENV1_OFFSET - PEB5_OFFSET; // 0x0f000

pub const MCB_MAGIC: u32 = 0x00cb_00cb;
pub const SPL_HEADER_MAGIC: u32 = 0x0002_ce92;

pub const MCB1_OFFSET: usize = 0x04_5000;
pub const SPL2_OFFSET: usize = 0x04_b000;
pub const MCB2_OFFSET: usize = 0x0a_9000;
pub const MCB3_OFFSET: usize = 0x0b_4000;
pub const SPL3_OFFSET: usize = 0x0b_a000;

pub const TEWA_REDUND_ENV_SIZE: usize = 0x4000;

pub const STOCK_BOOTCMD: &str = "run once;sdk boot_img";
pub const TEWA_BOOTCMD: &str = "run tewa_chain";
pub const TEWA_ONCE: &str =
    "mw.l 0x02000000 0 1;ubi write 0x02000000 tewa_mode 4;run stock_boot";
pub const TEWA_GO: &str =
    "if ubi read 0x01000000 tewa_uboot; then go 0x01000000; fi;run stock_boot";
pub const TEWA_CHK: &str =
    "if itest.l *0x02000000 == 0x53544f4b; then run stock_boot; else run tewa_go; fi";
pub const TEWA_CHAIN: &str = "ubi part image;mw.l 0x02000000 0 1;ubi read 0x02000000 tewa_mode 4;if itest.l *0x02000000 == 0x4f4e4345; then run tewa_once; else run tewa_chk; fi";

const TEWA_ENV_KEYS: &[&[u8]] = &[
    b"stock_boot",
    b"tewa_once",
    b"tewa_go",
    b"tewa_chk",
    b"tewa_chain",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UEnv {
    pub env_size: u32,
    pub crc: u32,
    pub entries: Vec<(Vec<u8>, Vec<u8>)>,
}

#[derive(Debug, Clone)]
pub struct LoaderCheck {
    pub copy0_crc: u32,
    pub copy1_crc: u32,
    pub copies_match: bool,
    pub copy0_active_bytes: usize,
    pub bootcmd: String,
    pub ethaddr_raw: Option<Vec<u8>>,
    pub already_migrated: bool,
}

#[derive(Debug, Clone)]
pub struct LoaderPatchPlan {
    pub old_copy0_crc: u32,
    pub old_copy1_crc: u32,
    pub new_crc: u32,
    pub new_active_bytes: usize,
    pub old_bootcmd: String,
    pub new_bootcmd: String,
    /// Complete replacement 128 KiB image for PEB 5 (`0x0a0000..0x0bffff`). Write FIRST.
    pub peb5: Vec<u8>,
    /// Complete replacement 128 KiB image for PEB 2 (`0x040000..0x05ffff`). Write SECOND.
    pub peb2: Vec<u8>,
    pub base_env: UEnv,
}

fn read_u32_le(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

impl UEnv {
    pub fn parse(record: &[u8]) -> Result<Self, String> {
        if record.len() < UENV_RECORD_SIZE {
            return Err(format!(
                "uEnv record too short: {} bytes (need {UENV_RECORD_SIZE})",
                record.len()
            ));
        }
        let magic = read_u32_le(record, 0).expect("header");
        if magic != UENV_MAGIC {
            return Err(format!(
                "Invalid uEnv magic 0x{magic:08x} (expected 0x{UENV_MAGIC:08x})"
            ));
        }
        let env_size = read_u32_le(record, 4).expect("header");
        if env_size as usize != UENV_ENV_SIZE {
            return Err(format!(
                "Unexpected uEnv size {env_size} (0x{env_size:x}); expected {UENV_ENV_SIZE} (0x{UENV_ENV_SIZE:x})"
            ));
        }
        let stored_crc = read_u32_le(record, 8).expect("header");
        let payload = &record[UENV_HEADER_SIZE..UENV_RECORD_SIZE];
        let computed_crc = hash::crc32(payload);
        if stored_crc != computed_crc {
            return Err(format!(
                "uEnv CRC32 mismatch: stored 0x{stored_crc:08x}, computed 0x{computed_crc:08x}"
            ));
        }

        let entries = parse_entries(payload)?;
        Ok(Self {
            env_size,
            crc: stored_crc,
            entries,
        })
    }

    pub fn active_bytes(&self) -> usize {
        if self.entries.is_empty() {
            return 2;
        }
        let mut total = 0usize;
        for (k, v) in &self.entries {
            total += k.len() + 1 + v.len() + 1;
        }
        total + 1 // trailing NUL completing `\0\0`
    }

    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|(k, _)| k.as_slice() == key)
            .map(|(_, v)| v.as_slice())
    }

    pub fn get_lossy(&self, key: &[u8]) -> Option<String> {
        self.get(key)
            .map(|v| String::from_utf8_lossy(v).into_owned())
    }

    pub fn set(&mut self, key: &[u8], value: &[u8]) -> Result<(), String> {
        if key.is_empty() || key.contains(&b'=') || key.contains(&0) {
            return Err("Invalid uEnv key".to_string());
        }
        if value.contains(&0) {
            return Err("uEnv value must not contain NUL bytes".to_string());
        }
        if let Some((_, existing)) = self.entries.iter_mut().find(|(k, _)| k.as_slice() == key) {
            existing.clear();
            existing.extend_from_slice(value);
        } else {
            self.entries.push((key.to_vec(), value.to_vec()));
        }
        Ok(())
    }

    pub fn remove(&mut self, key: &[u8]) {
        self.entries.retain(|(k, _)| k.as_slice() != key);
    }

    /// Encodes a Broadcom `uEnv` record of exactly `UENV_RECORD_SIZE` (0x4008) bytes,
    /// zero-padding unused bytes inside the 16380-byte CRC32 payload.
    pub fn encode(&self) -> Result<(Vec<u8>, u32, usize), String> {
        let mut payload = vec![0u8; UENV_DATA_SIZE];
        let mut pos = 0usize;
        for (k, v) in &self.entries {
            if k.is_empty() || k.contains(&b'=') || k.contains(&0) || v.contains(&0) {
                return Err("uEnv contains invalid key/value bytes".to_string());
            }
            let needed = k.len() + 1 + v.len() + 1;
            if pos + needed + 1 >= UENV_MAX_ACTIVE_BYTES {
                return Err(format!(
                    "uEnv active size would reach {} bytes (limit < {UENV_MAX_ACTIVE_BYTES} bytes)",
                    pos + needed + 1
                ));
            }
            payload[pos..pos + k.len()].copy_from_slice(k);
            pos += k.len();
            payload[pos] = b'=';
            pos += 1;
            payload[pos..pos + v.len()].copy_from_slice(v);
            pos += v.len();
            payload[pos] = 0;
            pos += 1;
        }
        let active_len = if self.entries.is_empty() { 2 } else { pos + 1 };
        if active_len >= UENV_MAX_ACTIVE_BYTES {
            return Err(format!(
                "uEnv active size {active_len} bytes must be strictly < {UENV_MAX_ACTIVE_BYTES} bytes"
            ));
        }
        // `payload` is already zero-initialized, so bytes [pos..UENV_DATA_SIZE] are 0x00,
        // yielding the terminating `\0\0` and zero-padded remainder.
        let crc = hash::crc32(&payload);
        let mut record = Vec::with_capacity(UENV_RECORD_SIZE);
        record.extend_from_slice(&UENV_MAGIC.to_le_bytes());
        record.extend_from_slice(&(UENV_ENV_SIZE as u32).to_le_bytes());
        record.extend_from_slice(&crc.to_le_bytes());
        record.extend_from_slice(&payload);
        debug_assert_eq!(record.len(), UENV_RECORD_SIZE);
        Ok((record, crc, active_len))
    }

    pub fn apply_tewa_chain(&mut self) -> Result<(), String> {
        self.set(b"bootcmd", TEWA_BOOTCMD.as_bytes())?;
        self.set(b"stock_boot", STOCK_BOOTCMD.as_bytes())?;
        self.set(b"tewa_once", TEWA_ONCE.as_bytes())?;
        self.set(b"tewa_go", TEWA_GO.as_bytes())?;
        self.set(b"tewa_chk", TEWA_CHK.as_bytes())?;
        self.set(b"tewa_chain", TEWA_CHAIN.as_bytes())?;
        Ok(())
    }

    pub fn remove_tewa_chain(&mut self) -> Result<(), String> {
        let restore_cmd = self
            .get(b"stock_boot")
            .filter(|v| !v.is_empty())
            .map(<[u8]>::to_vec)
            .unwrap_or_else(|| STOCK_BOOTCMD.as_bytes().to_vec());
        self.set(b"bootcmd", &restore_cmd)?;
        for key in TEWA_ENV_KEYS {
            self.remove(key);
        }
        Ok(())
    }
}

fn parse_entries(payload: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
    let mut entries = Vec::new();
    let mut cursor = 0usize;
    if payload.first() == Some(&0) {
        return Ok(entries);
    }
    while cursor < payload.len() {
        let rel_end = payload[cursor..]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| "uEnv payload is missing NUL terminator".to_string())?;
        let raw = &payload[cursor..cursor + rel_end];
        let eq = raw
            .iter()
            .position(|&b| b == b'=')
            .ok_or_else(|| "uEnv entry is missing '=' delimiter".to_string())?;
        if eq == 0 {
            return Err("uEnv entry has an empty key".to_string());
        }
        entries.push((raw[..eq].to_vec(), raw[eq + 1..].to_vec()));
        cursor += rel_end + 1;
        if payload.get(cursor) == Some(&0) {
            return Ok(entries);
        }
    }
    Err("uEnv payload is missing terminating double-NUL".to_string())
}

pub fn verify_sibling_magics(loader: &[u8]) -> Result<(), String> {
    if loader.len() != LOADER_SIZE {
        return Err(format!(
            "Unexpected loader size {} (0x{:x}); expected {LOADER_SIZE} (0x{LOADER_SIZE:x})",
            loader.len(),
            loader.len()
        ));
    }
    let checks = [
        ("MCB1", MCB1_OFFSET, MCB_MAGIC),
        ("SPL2", SPL2_OFFSET, SPL_HEADER_MAGIC),
        ("MCB2", MCB2_OFFSET, MCB_MAGIC),
        ("MCB3", MCB3_OFFSET, MCB_MAGIC),
        ("SPL3", SPL3_OFFSET, SPL_HEADER_MAGIC),
    ];
    for (name, offset, expected) in checks {
        let actual = read_u32_le(loader, offset)
            .ok_or_else(|| format!("loader truncated reading {name} at 0x{offset:x}"))?;
        if actual != expected {
            return Err(format!(
                "Sibling header check failed: {name} at 0x{offset:06x} is 0x{actual:08x}, expected 0x{expected:08x}"
            ));
        }
    }
    Ok(())
}

pub fn inspect_loader(loader: &[u8]) -> Result<(LoaderCheck, UEnv, UEnv), String> {
    verify_sibling_magics(loader)?;
    let env0 = UEnv::parse(&loader[UENV0_OFFSET..UENV0_OFFSET + UENV_RECORD_SIZE])
        .map_err(|e| format!("uEnv copy 0 (PEB 2 @ 0x{UENV0_OFFSET:06x}): {e}"))?;
    let env1 = UEnv::parse(&loader[UENV1_OFFSET..UENV1_OFFSET + UENV_RECORD_SIZE])
        .map_err(|e| format!("uEnv copy 1 (PEB 5 @ 0x{UENV1_OFFSET:06x}): {e}"))?;
    let bootcmd = env0.get_lossy(b"bootcmd").unwrap_or_default();
    let already_migrated =
        bootcmd == TEWA_BOOTCMD && env0.get(b"tewa_chain").is_some() && env0.get(b"tewa_go").is_some();
    let check = LoaderCheck {
        copy0_crc: env0.crc,
        copy1_crc: env1.crc,
        copies_match: env0.entries == env1.entries,
        copy0_active_bytes: env0.active_bytes(),
        bootcmd,
        ethaddr_raw: env0.get(b"ethaddr").map(<[u8]>::to_vec),
        already_migrated,
    };
    Ok((check, env0, env1))
}

fn build_patch_plan(
    loader: &[u8],
    env0: &UEnv,
    env1: &UEnv,
    mut patched: UEnv,
) -> Result<LoaderPatchPlan, String> {
    let old_bootcmd = env0.get_lossy(b"bootcmd").unwrap_or_default();
    let new_bootcmd = patched.get_lossy(b"bootcmd").unwrap_or_default();
    let (encoded, new_crc, new_active_bytes) = patched.encode()?;
    patched.crc = new_crc;

    // Re-parse our own encoded record before touching flash.
    let reparsed = UEnv::parse(&encoded)
        .map_err(|e| format!("Internal error: re-parsing encoded uEnv failed: {e}"))?;
    if reparsed.crc != new_crc || reparsed.entries != patched.entries {
        return Err("Internal error: encoded uEnv round-trip mismatch".to_string());
    }

    // Build PEB 5 replacement (uEnv copy 1 at +0x0f000..+0x13008).
    let mut peb5 = loader[PEB5_OFFSET..PEB5_OFFSET + PEB_SIZE].to_vec();
    peb5[UENV1_REL_IN_PEB5..UENV1_REL_IN_PEB5 + UENV_RECORD_SIZE].copy_from_slice(&encoded);

    // Build PEB 2 replacement (uEnv copy 0 at +0x00000..+0x04008).
    let mut peb2 = loader[PEB2_OFFSET..PEB2_OFFSET + PEB_SIZE].to_vec();
    peb2[..UENV_RECORD_SIZE].copy_from_slice(&encoded);

    // Verify sibling regions are untouched byte-for-byte.
    if peb2[UENV_RECORD_SIZE..] != loader[PEB2_OFFSET + UENV_RECORD_SIZE..PEB2_OFFSET + PEB_SIZE] {
        return Err("Internal error: PEB 2 sibling region modified".to_string());
    }
    if peb5[..UENV1_REL_IN_PEB5] != loader[PEB5_OFFSET..PEB5_OFFSET + UENV1_REL_IN_PEB5] {
        return Err("Internal error: PEB 5 prefix region modified".to_string());
    }
    if peb5[UENV1_REL_IN_PEB5 + UENV_RECORD_SIZE..]
        != loader[PEB5_OFFSET + UENV1_REL_IN_PEB5 + UENV_RECORD_SIZE..PEB5_OFFSET + PEB_SIZE]
    {
        return Err("Internal error: PEB 5 suffix region modified".to_string());
    }

    // Verify sibling magics in the candidate PEBs themselves.
    let mut candidate = loader.to_vec();
    candidate[PEB5_OFFSET..PEB5_OFFSET + PEB_SIZE].copy_from_slice(&peb5);
    candidate[PEB2_OFFSET..PEB2_OFFSET + PEB_SIZE].copy_from_slice(&peb2);
    verify_sibling_magics(&candidate)?;

    Ok(LoaderPatchPlan {
        old_copy0_crc: env0.crc,
        old_copy1_crc: env1.crc,
        new_crc,
        new_active_bytes,
        old_bootcmd,
        new_bootcmd,
        peb5,
        peb2,
        base_env: env0.clone(),
    })
}

pub fn plan_install(loader: &[u8]) -> Result<LoaderPatchPlan, String> {
    let (_check, env0, env1) = inspect_loader(loader)?;
    let mut patched = env0.clone();
    patched.apply_tewa_chain()?;
    build_patch_plan(loader, &env0, &env1, patched)
}

pub fn plan_uninstall(loader: &[u8]) -> Result<LoaderPatchPlan, String> {
    let (_check, env0, env1) = inspect_loader(loader)?;
    let mut patched = env0.clone();
    patched.remove_tewa_chain()?;
    build_patch_plan(loader, &env0, &env1, patched)
}

/// Patches the loader uEnv with caller-supplied identity entries and builds
/// the replacement PEB 5 / PEB 2 plan. Only entry values are changed; all other
/// entries (boot chain, siblings, etc.) are preserved byte-for-byte in siblings.
pub fn plan_set_env(
    loader: &[u8],
    patches: &[(&[u8], &[u8])],
) -> Result<LoaderPatchPlan, String> {
    if patches.is_empty() {
        return Err("No uEnv changes supplied".to_string());
    }
    let (check, env0, env1) = inspect_loader(loader)?;
    if !check.copies_match {
        return Err(
            "loader uEnv copies differ; refusing identity write until both copies are consistent"
                .to_string(),
        );
    }
    let mut patched = env0.clone();
    for (key, value) in patches {
        patched.set(key, value)?;
    }
    if patched.entries == env0.entries {
        return Err("uEnv values are already identical; nothing to write".to_string());
    }
    build_patch_plan(loader, &env0, &env1, patched)
}

/// Validates a 2 MiB backup image before allowing rollback onto `loader`.
pub fn validate_backup_loader(loader: &[u8]) -> Result<(Vec<u8>, Vec<u8>, LoaderCheck), String> {
    let (check, _, _) = inspect_loader(loader)?;
    let peb5 = loader[PEB5_OFFSET..PEB5_OFFSET + PEB_SIZE].to_vec();
    let peb2 = loader[PEB2_OFFSET..PEB2_OFFSET + PEB_SIZE].to_vec();
    Ok((peb5, peb2, check))
}

/// Strips trailing ASCII `\r`/`\n` from a stock env value (e.g., `ethaddr=...\n`).
pub fn strip_trailing_newlines(raw: &[u8]) -> &[u8] {
    let mut end = raw.len();
    while end > 0 && matches!(raw[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    &raw[..end]
}

/// Builds a standard U-Boot `CONFIG_ENV_REDUNDANT` image (`CONFIG_ENV_SIZE = 0x4000`).
/// Layout: `[0..4]` IEEE CRC32 LE over `[5..0x4000)`, `[4]` flags, `[5..0x4000]` NUL-separated entries + `\0\0` + zero pad.
pub fn encode_tewa_redundant_env(stock_env: &UEnv, flags: u8) -> Result<Vec<u8>, String> {
    let mut entries: Vec<(&[u8], Vec<u8>)> = Vec::new();
    if let Some(ethaddr) = stock_env.get(b"ethaddr") {
        let clean = strip_trailing_newlines(ethaddr);
        if !clean.is_empty() {
            entries.push((b"ethaddr", clean.to_vec()));
        }
    }
    entries.push((b"httpd_dhcp", b"1".to_vec()));
    entries.push((b"httpd_dhcp_end", b"192.168.1.199".to_vec()));
    entries.push((b"httpd_dhcp_start", b"192.168.1.100".to_vec()));
    entries.push((b"ipaddr", b"192.168.1.1".to_vec()));
    entries.push((b"loadaddr", b"0x01000000".to_vec()));
    entries.push((b"netmask", b"255.255.255.0".to_vec()));
    entries.push((b"tewa_boot_default", b"recovery".to_vec()));

    let mut buf = vec![0u8; TEWA_REDUND_ENV_SIZE];
    buf[4] = flags;
    let mut pos = 5usize;
    for (k, v) in entries {
        let needed = k.len() + 1 + v.len() + 1;
        if pos + needed + 1 > buf.len() {
            return Err("Redundant U-Boot env overflow".to_string());
        }
        buf[pos..pos + k.len()].copy_from_slice(k);
        pos += k.len();
        buf[pos] = b'=';
        pos += 1;
        buf[pos..pos + v.len()].copy_from_slice(&v);
        pos += v.len();
        buf[pos] = 0;
        pos += 1;
    }
    let crc = hash::crc32(&buf[5..]);
    buf[0..4].copy_from_slice(&crc.to_le_bytes());
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_loader() -> Vec<u8> {
        let mut loader = vec![0xaau8; LOADER_SIZE];
        loader[MCB1_OFFSET..MCB1_OFFSET + 4].copy_from_slice(&MCB_MAGIC.to_le_bytes());
        loader[SPL2_OFFSET..SPL2_OFFSET + 4].copy_from_slice(&SPL_HEADER_MAGIC.to_le_bytes());
        loader[MCB2_OFFSET..MCB2_OFFSET + 4].copy_from_slice(&MCB_MAGIC.to_le_bytes());
        loader[MCB3_OFFSET..MCB3_OFFSET + 4].copy_from_slice(&MCB_MAGIC.to_le_bytes());
        loader[SPL3_OFFSET..SPL3_OFFSET + 4].copy_from_slice(&SPL_HEADER_MAGIC.to_le_bytes());

        let env = UEnv {
            env_size: UENV_ENV_SIZE as u32,
            crc: 0,
            entries: vec![
                (b"bootcmd".to_vec(), STOCK_BOOTCMD.as_bytes().to_vec()),
                (b"ethaddr".to_vec(), b"02:00:00:00:00:01\n".to_vec()),
            ],
        };
        let (rec, _, _) = env.encode().unwrap();
        loader[UENV0_OFFSET..UENV0_OFFSET + UENV_RECORD_SIZE].copy_from_slice(&rec);
        loader[UENV1_OFFSET..UENV1_OFFSET + UENV_RECORD_SIZE].copy_from_slice(&rec);
        loader
    }

    #[test]
    fn preserves_raw_ethaddr_newline_and_siblings() {
        let orig = synthetic_loader();
        let plan = plan_install(&orig).unwrap();
        let patched_env = UEnv::parse(&plan.peb2[..UENV_RECORD_SIZE]).unwrap();
        assert_eq!(
            patched_env.get(b"ethaddr"),
            Some(b"02:00:00:00:00:01\n".as_slice())
        );
        assert_eq!(patched_env.get(b"bootcmd"), Some(TEWA_BOOTCMD.as_bytes()));
        assert_eq!(patched_env.get(b"tewa_chain"), Some(TEWA_CHAIN.as_bytes()));
        assert!(plan.new_active_bytes < UENV_MAX_ACTIVE_BYTES);
        assert_eq!(
            &plan.peb2[UENV_RECORD_SIZE..],
            &orig[PEB2_OFFSET + UENV_RECORD_SIZE..PEB2_OFFSET + PEB_SIZE]
        );
        assert_eq!(
            &plan.peb5[..UENV1_REL_IN_PEB5],
            &orig[PEB5_OFFSET..PEB5_OFFSET + UENV1_REL_IN_PEB5]
        );
        assert_eq!(
            &plan.peb5[UENV1_REL_IN_PEB5 + UENV_RECORD_SIZE..],
            &orig[PEB5_OFFSET + UENV1_REL_IN_PEB5 + UENV_RECORD_SIZE..PEB5_OFFSET + PEB_SIZE]
        );

        let redund = encode_tewa_redundant_env(&plan.base_env, 1).unwrap();
        assert_eq!(redund.len(), TEWA_REDUND_ENV_SIZE);
        let stored = u32::from_le_bytes(redund[0..4].try_into().unwrap());
        assert_eq!(stored, hash::crc32(&redund[5..]));
        assert_eq!(redund[4], 1);
        let entries = parse_entries(&redund[5..]).unwrap();
        assert!(entries.contains(&(b"ethaddr".to_vec(), b"02:00:00:00:00:01".to_vec())));
        assert!(entries.contains(&(b"httpd_dhcp".to_vec(), b"1".to_vec())));
        assert!(entries.contains(&(b"tewa_boot_default".to_vec(), b"recovery".to_vec())));
    }

    #[test]
    fn rejects_env_exceeding_8184_bytes() {
        let env = UEnv {
            env_size: UENV_ENV_SIZE as u32,
            crc: 0,
            entries: vec![(b"big".to_vec(), vec![b'A'; 8200])],
        };
        assert!(env.encode().is_err());
    }

    #[test]
    fn rejects_corrupt_sibling_magic() {
        let mut loader = synthetic_loader();
        loader[MCB3_OFFSET] ^= 0xff;
        assert!(plan_install(&loader).is_err());
    }
}
