// SPDX-License-Identifier: GPL-2.0-or-later

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::board::BoardProfile;
use crate::display::format_size;
use crate::hash;
use crate::image;
use crate::mtd::{self, MtdDevice};
use crate::ubi;
use crate::uenv::{self, LOADER_SIZE, PAGE_SIZE, PEB2_OFFSET, PEB5_OFFSET, PEB_SIZE};

pub const BACKUP_PATH: &str = "/tmp/tewa1108v-loader-backup.bin";
pub const UNINSTALL_BACKUP_PATH: &str = "/tmp/tewa1108v-loader-pre-uninstall-backup.bin";
pub const IDENTITY_BACKUP_PATH: &str = "/tmp/tewa1108v-loader-identity-backup.bin";
pub const IDENTITY_ENV_KEYS: &[&str] = &[
    "ethaddr",
    "gponsn",
    "tyNASN",
    "tyNASNE",
    "tymanufacturerOUI",
    "tySerialNumHead",
];

#[derive(Debug, Clone, Serialize)]
pub struct InstallReport {
    pub ok: bool,
    pub message: String,
    pub uboot_size: usize,
    pub uboot_sha256: String,
    pub uboot_banner: String,
    pub uboot_model: Option<String>,
    pub uboot_vol_id: i32,
    pub uboot_reserved_pebs: u64,
    pub mode_vol_id: i32,
    pub env_vol_id: i32,
    pub env_r_vol_id: i32,
    pub env_seeded: bool,
    pub old_uenv_crc: String,
    pub new_uenv_crc: String,
    pub new_uenv_active_bytes: usize,
    pub backup_path: String,
    pub backup_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SimpleReport {
    pub ok: bool,
    pub message: String,
    pub old_uenv_crc: Option<String>,
    pub new_uenv_crc: Option<String>,
}

pub fn kernel_release() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn backup_exists() -> bool {
    Path::new(BACKUP_PATH).is_file()
}

pub fn backup_filename() -> String {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("tewa1108v-loader-backup-{stamp}.bin")
}

fn require_root() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("This operation requires root privileges".to_string());
    }
    Ok(())
}

fn verify_loader_geometry(device: &MtdDevice) -> Result<(), String> {
    let target = device.partition.path.display();
    if device.partition.size != LOADER_SIZE as u64
        || device.erase_size != PEB_SIZE as u64
        || device.write_size != PAGE_SIZE as u64
        || !device.is_nand()
    {
        return Err(format!(
            "{target} does not match expected TEWA-1108V loader NAND geometry: \
             size {}, eraseblock {}, page {}, type {}",
            device.partition.size, device.erase_size, device.write_size, device.mtd_type
        ));
    }
    Ok(())
}

fn write_backup_file(path: &str, data: &[u8]) -> Result<String, String> {
    let mut file =
        File::create(path).map_err(|e| format!("Creating backup {path} failed: {e}"))?;
    file.write_all(data)
        .map_err(|e| format!("Writing backup {path} failed: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("Syncing backup {path} failed: {e}"))?;
    let meta = fs::metadata(path).map_err(|e| format!("Stat backup {path} failed: {e}"))?;
    if meta.len() != data.len() as u64 {
        return Err(format!(
            "Backup {path} size mismatch: wrote {}, expected {}",
            meta.len(),
            data.len()
        ));
    }
    Ok(hash::sha256_hex(data))
}

pub fn check_system() -> Result<String, String> {
    let mut out = String::new();
    let euid = unsafe { libc::geteuid() };
    out.push_str(&format!(
        "kernel: {}\nuid: {euid}\n",
        kernel_release().unwrap_or_else(|| "unknown".to_string())
    ));

    let all_mtd = mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
    let physical = mtd::physical_partitions(&all_mtd);
    let gluebi_count = all_mtd.len() - physical.len();
    out.push_str(&format!(
        "physical MTD partitions: {} (skipped {gluebi_count} gluebi)\n",
        physical.len()
    ));
    for p in &physical {
        out.push_str(&format!(
            "  mtd{}: \"{}\" size={} erase={} writable={}\n",
            p.index,
            p.name,
            format_size(p.size),
            format_size(p.erase_size),
            if p.writeable() { "yes" } else { "no" }
        ));
    }

    match mtd::find_loader_partition(&all_mtd) {
        Ok(loader_part) => match MtdDevice::open_readonly(loader_part.clone()) {
            Ok(dev) => {
                if let Err(err) = verify_loader_geometry(&dev) {
                    out.push_str(&format!("loader geometry: ERROR: {err}\n"));
                } else {
                    let mut buf = vec![0u8; LOADER_SIZE];
                    match dev.read_exact_at(0, &mut buf) {
                        Ok(()) => match uenv::inspect_loader(&buf) {
                            Ok((info, _, _)) => {
                                out.push_str(&format!(
                                    "loader uEnv: copy0=0x{:08x} copy1=0x{:08x} match={} active={} B (< {})\n",
                                    info.copy0_crc,
                                    info.copy1_crc,
                                    info.copies_match,
                                    info.copy0_active_bytes,
                                    uenv::UENV_MAX_ACTIVE_BYTES
                                ));
                                out.push_str(&format!("loader bootcmd: {}\n", info.bootcmd));
                                out.push_str(&format!(
                                    "migrated: {}\n",
                                    if info.already_migrated { "yes" } else { "no" }
                                ));
                                let b5 = dev.check_eraseblock_good(PEB5_OFFSET as u64);
                                let b2 = dev.check_eraseblock_good(PEB2_OFFSET as u64);
                                out.push_str(&format!(
                                    "PEB 5 badblock check: {}\nPEB 2 badblock check: {}\n",
                                    if b5.is_ok() { "good" } else { "BAD" },
                                    if b2.is_ok() { "good" } else { "BAD" }
                                ));
                            }
                            Err(err) => out.push_str(&format!("loader uEnv: ERROR: {err}\n")),
                        },
                        Err(err) => out.push_str(&format!("loader read: ERROR: {err}\n")),
                    }
                }
            }
            Err(err) => out.push_str(&format!("loader open: ERROR: {err}\n")),
        },
        Err(err) => out.push_str(&format!("loader: ERROR: {err}\n")),
    }

    match ubi::discover_ubi0() {
        Ok((info, vols)) => {
            out.push_str(&format!(
                "ubi0: leb={} avail_pebs={} total_pebs={} bad_pebs={}\n",
                format_size(info.leb_size),
                info.avail_eraseblocks,
                info.total_eraseblocks,
                info.bad_peb_count
            ));
            for v in vols {
                out.push_str(&format!(
                    "  ubi0_{}: \"{}\" type={} data={} reserved_ebs={}\n",
                    v.vol_id,
                    v.name,
                    v.vol_type,
                    format_size(v.data_bytes),
                    v.reserved_ebs
                ));
            }
        }
        Err(err) => out.push_str(&format!("ubi0: ERROR: {err}\n")),
    }
    Ok(out)
}

pub fn dry_run(upload: Option<&[u8]>) -> Result<String, String> {
    let mut out = String::new();
    let mut uboot_pebs_note = None;

    if let Some(data) = upload {
        let img = image::validate_uboot_for_board(data, BoardProfile::Tewa1108v)?;
        out.push_str(&format!(
            "image: OK ({}, sha256={}, banner=\"{}\", model={:?})\n",
            format_size(img.size as u64),
            img.sha256,
            img.banner,
            img.model
        ));
        uboot_pebs_note = Some(img.size);
    }

    let all_mtd = mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
    let loader_part = mtd::find_loader_partition(&all_mtd)?;
    let dev = MtdDevice::open_readonly(loader_part)
        .map_err(|e| format!("Opening loader read-only failed: {e}"))?;
    verify_loader_geometry(&dev)?;
    dev.check_eraseblock_good(PEB5_OFFSET as u64)?;
    dev.check_eraseblock_good(PEB2_OFFSET as u64)?;

    let mut current = vec![0u8; LOADER_SIZE];
    dev.read_exact_at(0, &mut current)
        .map_err(|e| format!("Reading loader failed: {e}"))?;
    let plan = uenv::plan_install(&current)?;
    out.push_str(&format!(
        "loader plan: OK (copy0=0x{:08x} copy1=0x{:08x} -> new=0x{:08x}, active={} B < {})\n",
        plan.old_copy0_crc,
        plan.old_copy1_crc,
        plan.new_crc,
        plan.new_active_bytes,
        uenv::UENV_MAX_ACTIVE_BYTES
    ));
    out.push_str(&format!(
        "bootcmd: \"{}\" -> \"{}\"\n",
        plan.old_bootcmd, plan.new_bootcmd
    ));
    out.push_str("sibling checks: MCB1/SPL2/MCB2/MCB3/SPL3 preserved byte-for-byte\n");

    let (ubi_info, vols) = ubi::discover_ubi0()?;
    if let Some(len) = uboot_pebs_note {
        let pebs = ubi::uboot_reserved_pebs(len, ubi_info.leb_size)?;
        let extra = u64::from(!vols.iter().any(|v| v.name == ubi::VOL_NAME_TEWA_MODE))
            + u64::from(!vols.iter().any(|v| v.name == ubi::VOL_NAME_TEWA_ENV))
            + u64::from(!vols.iter().any(|v| v.name == ubi::VOL_NAME_TEWA_ENV_R));
        let need = pebs + extra;
        if ubi_info.avail_eraseblocks < need {
            return Err(format!(
                "Insufficient free PEBs on ubi0: need {need}, available {}",
                ubi_info.avail_eraseblocks
            ));
        }
        out.push_str(&format!(
            "ubi0 plan: OK (tewa_uboot={pebs} PEBs, total needed={need} PEBs, available={} PEBs)\n",
            ubi_info.avail_eraseblocks
        ));
    } else {
        out.push_str(&format!(
            "ubi0: OK (leb={}, available={} PEBs)\n",
            format_size(ubi_info.leb_size),
            ubi_info.avail_eraseblocks
        ));
    }
    out.push_str("dry-run complete: no flash or UBI changes were made\n");
    Ok(out)
}

pub fn install(upload: &[u8]) -> Result<InstallReport, String> {
    require_root()?;
    let img = image::validate_uboot_for_board(upload, BoardProfile::Tewa1108v)?;

    let all_mtd = mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
    let loader_part = mtd::find_loader_partition(&all_mtd)?;
    if !loader_part.writeable() {
        return Err(format!(
            "{} is read-only (MTD_WRITEABLE is clear)",
            loader_part.path.display()
        ));
    }
    let dev = MtdDevice::open(loader_part)
        .map_err(|e| format!("Opening loader read-write failed: {e}"))?;
    verify_loader_geometry(&dev)?;

    let mut current = vec![0u8; LOADER_SIZE];
    dev.read_exact_at(0, &mut current)
        .map_err(|e| format!("Reading loader failed: {e}"))?;

    let plan = uenv::plan_install(&current)?;
    dev.check_eraseblock_good(PEB5_OFFSET as u64)?;
    dev.check_eraseblock_good(PEB2_OFFSET as u64)?;

    // Phase A: install & SHA-256 verify UBI volumes FIRST before touching loader!
    // Save the 2 MiB loader backup right before Phase B so a Phase A failure does not
    // prematurely surface the loader rollback button when PEB 5 / PEB 2 are untouched.
    let phase_a = ubi::install_phase_a_volumes(upload, &plan.base_env)?;

    let backup_sha256 = write_backup_file(BACKUP_PATH, &current)?;

    // Phase B: write PEB 5 FIRST, verify full 128 KiB readback; ONLY THEN write PEB 2.
    dev.write_eraseblock(PEB5_OFFSET as u64, &plan.peb5)
        .map_err(|e| {
            format!(
                "Phase B failed writing PEB 5 (0x{PEB5_OFFSET:06x}): {e}. \
                 PEB 2 was NOT modified. Backup is at {BACKUP_PATH}."
            )
        })?;

    dev.write_eraseblock(PEB2_OFFSET as u64, &plan.peb2)
        .map_err(|e| {
            format!(
                "Phase B failed writing PEB 2 (0x{PEB2_OFFSET:06x}): {e}. \
                 PEB 5 was updated; use rollback to restore both PEBs from {BACKUP_PATH}."
            )
        })?;

    unsafe { libc::sync() };

    let message = format!(
        "Migration complete! U-Boot {} ({}) installed to tewa_uboot (vol {}, {} PEBs, SHA-256 verified); \
         tewa_mode (vol {}), tewa_env (vol {}), tewa_env_r (vol {}); \
         loader PEB 5 then PEB 2 updated & 128 KiB readback verified (CRC 0x{:08x} -> 0x{:08x}). \
         Pre-flash backup saved at {BACKUP_PATH}.",
        format_size(img.size as u64),
        img.banner,
        phase_a.uboot_vol_id,
        phase_a.uboot_reserved_pebs,
        phase_a.mode_vol_id,
        phase_a.env_vol_id,
        phase_a.env_r_vol_id,
        plan.old_copy0_crc,
        plan.new_crc,
    );

    Ok(InstallReport {
        ok: true,
        message,
        uboot_size: img.size,
        uboot_sha256: img.sha256,
        uboot_banner: img.banner,
        uboot_model: img.model,
        uboot_vol_id: phase_a.uboot_vol_id,
        uboot_reserved_pebs: phase_a.uboot_reserved_pebs,
        mode_vol_id: phase_a.mode_vol_id,
        env_vol_id: phase_a.env_vol_id,
        env_r_vol_id: phase_a.env_r_vol_id,
        env_seeded: phase_a.env_seeded,
        old_uenv_crc: format!("0x{:08x}", plan.old_copy0_crc),
        new_uenv_crc: format!("0x{:08x}", plan.new_crc),
        new_uenv_active_bytes: plan.new_active_bytes,
        backup_path: BACKUP_PATH.to_string(),
        backup_sha256,
    })
}

fn validate_identity_value(key: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!("{key} must be non-empty printable ASCII"));
    }
    match key {
        "ethaddr" => {
            let parts: Vec<&str> = value.split(':').collect();
            if parts.len() != 6
                || parts
                    .iter()
                    .any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(format!(
                    "ethaddr must be six hex octets separated by ':' (got {value:?})"
                ));
            }
        }
        "tymanufacturerOUI" => {
            if value.len() != 6 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "tymanufacturerOUI must be 6 hex digits (got {value:?})"
                ));
            }
        }
        "tySerialNumHead" => {
            if value.len() != 5 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "tySerialNumHead must be 5 hex digits (got {value:?})"
                ));
            }
        }
        "gponsn" => {
            if value.len() > 15 {
                return Err(
                    "gponsn must fit the 16-byte factory field (max 15 chars)".to_string(),
                );
            }
        }
        "tyNASN" | "tyNASNE" => {
            if value.len() > 31 {
                return Err(format!(
                    "{key} must fit the 32-byte factory field (max 31 chars)"
                ));
            }
        }
        _ => return Err(format!("{key} is not an allowed identity key")),
    }
    Ok(())
}

/// Updates identity entries in both loader uEnv copies. Uses the same PEB 5 -> PEB 2
/// erase/program/readback-verify path as the migration install, backs up the full
/// 2 MiB loader first, and refuses anything except the fixed identity-key allowlist.
pub fn set_env(patches: &[(String, String)]) -> Result<SimpleReport, String> {
    require_root()?;
    if patches.is_empty() {
        return Err("No identity changes supplied".to_string());
    }
    let mut seen = std::collections::BTreeSet::new();
    for (key, value) in patches {
        if !IDENTITY_ENV_KEYS.contains(&key.as_str()) {
            return Err(format!(
                "Refusing to edit non-identity uEnv key {key:?}; allowed: {}",
                IDENTITY_ENV_KEYS.join(", ")
            ));
        }
        if !seen.insert(key.as_str()) {
            return Err(format!("Duplicate identity key {key}"));
        }
        validate_identity_value(key, value)?;
    }

    let all_mtd = mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
    let loader_part = mtd::find_loader_partition(&all_mtd)?;
    if !loader_part.writeable() {
        return Err(format!(
            "{} is read-only (MTD_WRITEABLE is clear)",
            loader_part.path.display()
        ));
    }
    let dev = MtdDevice::open(loader_part)
        .map_err(|e| format!("Opening loader read-write failed: {e}"))?;
    verify_loader_geometry(&dev)?;
    dev.check_eraseblock_good(PEB5_OFFSET as u64)?;
    dev.check_eraseblock_good(PEB2_OFFSET as u64)?;

    let mut current = vec![0u8; LOADER_SIZE];
    dev.read_exact_at(0, &mut current)
        .map_err(|e| format!("Reading loader failed: {e}"))?;
    let patch_refs: Vec<(&[u8], &[u8])> = patches
        .iter()
        .map(|(key, value)| (key.as_bytes(), value.as_bytes()))
        .collect();
    let plan = uenv::plan_set_env(&current, &patch_refs)?;

    let backup_sha256 = write_backup_file(IDENTITY_BACKUP_PATH, &current)?;

    dev.write_eraseblock(PEB5_OFFSET as u64, &plan.peb5)
        .map_err(|e| {
            format!(
                "Identity update failed writing PEB 5 (0x{PEB5_OFFSET:06x}): {e}. PEB 2 was NOT modified. Backup is at {IDENTITY_BACKUP_PATH}."
            )
        })?;
    dev.write_eraseblock(PEB2_OFFSET as u64, &plan.peb2)
        .map_err(|e| {
            format!(
                "Identity update failed writing PEB 2 (0x{PEB2_OFFSET:06x}): {e}. PEB 5 was updated; restore both PEBs from {IDENTITY_BACKUP_PATH}."
            )
        })?;

    unsafe { libc::sync() };

    let changes = patches
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(SimpleReport {
        ok: true,
        message: format!(
            "Updated loader uEnv identity in PEB 5 then PEB 2 (readback verified, CRC 0x{:08x} -> 0x{:08x}): {changes}. Pre-change backup saved at {IDENTITY_BACKUP_PATH} (sha256 {backup_sha256}).",
            plan.old_copy0_crc, plan.new_crc
        ),
        old_uenv_crc: Some(format!("0x{:08x}", plan.old_copy0_crc)),
        new_uenv_crc: Some(format!("0x{:08x}", plan.new_crc)),
    })
}

pub fn uninstall() -> Result<SimpleReport, String> {
    require_root()?;
    let all_mtd = mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
    let loader_part = mtd::find_loader_partition(&all_mtd)?;
    if !loader_part.writeable() {
        return Err(format!(
            "{} is read-only (MTD_WRITEABLE is clear)",
            loader_part.path.display()
        ));
    }
    let dev = MtdDevice::open(loader_part)
        .map_err(|e| format!("Opening loader read-write failed: {e}"))?;
    verify_loader_geometry(&dev)?;

    let mut current = vec![0u8; LOADER_SIZE];
    dev.read_exact_at(0, &mut current)
        .map_err(|e| format!("Reading loader failed: {e}"))?;

    let plan = uenv::plan_uninstall(&current)?;
    dev.check_eraseblock_good(PEB5_OFFSET as u64)?;
    dev.check_eraseblock_good(PEB2_OFFSET as u64)?;

    write_backup_file(UNINSTALL_BACKUP_PATH, &current)?;

    dev.write_eraseblock(PEB5_OFFSET as u64, &plan.peb5)
        .map_err(|e| format!("Uninstall failed writing PEB 5: {e}"))?;
    dev.write_eraseblock(PEB2_OFFSET as u64, &plan.peb2)
        .map_err(|e| format!("Uninstall failed writing PEB 2: {e}"))?;

    unsafe { libc::sync() };

    Ok(SimpleReport {
        ok: true,
        message: format!(
            "Restored stock bootcmd=\"{}\" in loader PEB 5 then PEB 2 (readback verified, CRC 0x{:08x} -> 0x{:08x}). \
             Pre-uninstall backup saved at {UNINSTALL_BACKUP_PATH}.",
            plan.new_bootcmd, plan.old_copy0_crc, plan.new_crc
        ),
        old_uenv_crc: Some(format!("0x{:08x}", plan.old_copy0_crc)),
        new_uenv_crc: Some(format!("0x{:08x}", plan.new_crc)),
    })
}

pub fn rollback() -> Result<SimpleReport, String> {
    require_root()?;
    let backup = fs::read(BACKUP_PATH)
        .map_err(|e| format!("Reading pre-flash backup {BACKUP_PATH} failed: {e}"))?;
    let (peb5, peb2, check) = uenv::validate_backup_loader(&backup)?;

    let all_mtd = mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
    let loader_part = mtd::find_loader_partition(&all_mtd)?;
    if !loader_part.writeable() {
        return Err(format!(
            "{} is read-only (MTD_WRITEABLE is clear)",
            loader_part.path.display()
        ));
    }
    let dev = MtdDevice::open(loader_part)
        .map_err(|e| format!("Opening loader read-write failed: {e}"))?;
    verify_loader_geometry(&dev)?;
    dev.check_eraseblock_good(PEB5_OFFSET as u64)?;
    dev.check_eraseblock_good(PEB2_OFFSET as u64)?;

    dev.write_eraseblock(PEB5_OFFSET as u64, &peb5)
        .map_err(|e| format!("Rollback failed writing PEB 5: {e}"))?;
    dev.write_eraseblock(PEB2_OFFSET as u64, &peb2)
        .map_err(|e| format!("Rollback failed writing PEB 2: {e}"))?;

    unsafe { libc::sync() };

    Ok(SimpleReport {
        ok: true,
        message: format!(
            "Rolled back loader PEB 5 then PEB 2 from {BACKUP_PATH} (readback verified, restored CRC 0x{:08x}, bootcmd=\"{}\").",
            check.copy0_crc, check.bootcmd
        ),
        old_uenv_crc: None,
        new_uenv_crc: Some(format!("0x{:08x}", check.copy0_crc)),
    })
}
