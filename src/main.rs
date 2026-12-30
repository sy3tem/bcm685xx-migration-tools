// SPDX-License-Identifier: GPL-2.0-or-later

#[cfg(target_os = "linux")]
mod linux_app {
    use std::io;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::Body;
    use axum::extract::{DefaultBodyLimit, Multipart, Path, State};
    use axum::http::{HeaderValue, StatusCode, header};
    use axum::response::{Html, IntoResponse, Response};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde::Serialize;
    use tokio::io::AsyncReadExt;
    use tokio_util::io::ReaderStream;

    use bcm685xx_migration_tools::board::BoardProfile;
    use bcm685xx_migration_tools::g3000t::{self, BootflagAction};
    use bcm685xx_migration_tools::{display, install, mtd, ubi};

    const INDEX_HTML: &str = include_str!("index.html");
    /// Large enough for G3000T Stage-1 (2 MiB) + Stage-2 U-Boot (1.2 MiB) multipart form.
    const MAX_UPLOAD_SIZE: usize = 4 * 1024 * 1024;
    static BUSY: AtomicBool = AtomicBool::new(false);

    #[derive(Clone)]
    struct AppState {
        board: BoardProfile,
    }

    #[derive(Serialize)]
    struct ApiMessage {
        ok: bool,
        message: String,
    }

    #[derive(Serialize)]
    struct ShaResponse {
        name: String,
        size: u64,
        sha256: String,
    }

    #[derive(Serialize)]
    struct StatusResponse {
        version: String,
        build: String,
        board: String,
        kernel: String,
        backup_exists: bool,
        physical_mtd_count: usize,
        ubi_volume_count: usize,
        ubi_avail_pebs: Option<u64>,
    }

    enum Command {
        Serve {
            listen: String,
            board: Option<BoardProfile>,
        },
        Check {
            board: Option<BoardProfile>,
        },
        DryRun {
            board: Option<BoardProfile>,
            uboot: Option<PathBuf>,
            stage1: Option<PathBuf>,
            force_otp_unverified: bool,
        },
        Install {
            board: Option<BoardProfile>,
            uboot: PathBuf,
            stage1: Option<PathBuf>,
            force_otp_unverified: bool,
            no_reboot: bool,
        },
        Uninstall {
            board: Option<BoardProfile>,
        },
        SetEnv {
            patches: Vec<(String, String)>,
        },
        SetBootflag {
            action: BootflagAction,
        },
    }

    fn build_identity() -> String {
        format!(
            "bcm685xx-migration-tools {} (built {})",
            env!("CARGO_PKG_VERSION"),
            env!("BUILD_STAMP")
        )
    }

    fn html_escape(text: &str) -> String {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }

    fn download_name(name: &str, prefix: &str) -> String {
        format!("{prefix}-{name}.bin")
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }

    fn mtd_table_html_for_board(partitions: &[mtd::Partition], board: BoardProfile) -> String {
        let physical = mtd::physical_partitions(partitions);
        if physical.is_empty() {
            return "<p class=\"hint\" data-t=\"noPartitions\">No physical MTD partitions found.</p>"
                .to_string();
        }
        let mut html = String::from(
            "<table><thead><tr>\
             <th data-t=\"device\">Device</th>\
             <th data-t=\"name\">Name</th>\
             <th data-t=\"size\">Size</th>\
             <th class=\"hide-sm\" data-t=\"eraseBlock\">Erase block</th>\
             <th class=\"hide-sm\" data-t=\"physicalOffset\">Physical offset</th>\
             <th data-t=\"writable\">Writable</th>\
             <th data-t=\"sha256\">SHA-256</th>\
             <th></th></tr></thead><tbody>",
        );
        for p in &physical {
            let offset = p
                .offset
                .map(|v| format!("0x{v:08x}"))
                .unwrap_or_else(|| "—".to_string());
            let writable = if p.writeable() {
                "<span class=\"yes\" data-t=\"yes\">yes</span>"
            } else {
                "<span class=\"no\" data-t=\"no\">no</span>"
            };
            let badge = if board == BoardProfile::SonyG3000t
                && g3000t::is_recommended_backup_mtd(&p.name)
            {
                " <span class=\"badge\" data-t=\"recommended\">Recommended</span>"
            } else {
                ""
            };
            let sha_id = format!("sha-mtd-{}", p.index);
            html.push_str(&format!(
                "<tr><td>mtd{}</td><td>{}{}</td><td>{}</td>\
                 <td class=\"hide-sm\">{}</td><td class=\"hide-sm\">{}</td>\
                 <td>{}</td>\
                 <td class=\"sha-cell\"><button type=\"button\" class=\"btn-link sha-btn\" data-url=\"/api/sha256/mtd/{}\" data-target=\"{sha_id}\" data-t=\"computeSha\">Compute</button> <span id=\"{sha_id}\" class=\"mono\"></span></td>\
                 <td><a data-t=\"download\" href=\"/backup/mtd/{}\">Download</a></td></tr>",
                p.index,
                html_escape(&p.name),
                badge,
                display::format_size(p.size),
                display::format_size(p.erase_size),
                offset,
                writable,
                p.index,
                p.index,
            ));
        }
        html.push_str("</tbody></table>");
        html
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn mtd_table_html(partitions: &[mtd::Partition]) -> String {
        mtd_table_html_for_board(partitions, BoardProfile::Tewa1108v)
    }

    fn ubi_table_html(volumes: &[ubi::UbiVolume]) -> String {
        if volumes.is_empty() {
            return "<p class=\"hint\" data-t=\"noUbi\">No UBI volumes found on ubi0.</p>"
                .to_string();
        }
        let mut html = String::from(
            "<table><thead><tr>\
             <th data-t=\"device\">Device</th>\
             <th data-t=\"name\">Name</th>\
             <th data-t=\"volType\">Type</th>\
             <th data-t=\"size\">Size</th>\
             <th data-t=\"sha256\">SHA-256</th>\
             <th></th></tr></thead><tbody>",
        );
        for v in volumes {
            let badge = if v.is_recommended_backup() {
                " <span class=\"badge\" data-t=\"recommended\">Recommended</span>"
            } else {
                ""
            };
            let sha_id = format!("sha-ubi-{}", v.vol_id);
            html.push_str(&format!(
                "<tr><td>ubi0_{}</td><td>{}{}</td><td>{}</td><td>{}</td>\
                 <td class=\"sha-cell\"><button type=\"button\" class=\"btn-link sha-btn\" data-url=\"/api/sha256/ubi/{}\" data-target=\"{sha_id}\" data-t=\"computeSha\">Compute</button> <span id=\"{sha_id}\" class=\"mono\"></span></td>\
                 <td><a data-t=\"download\" href=\"/backup/ubi/{}\">Download</a></td></tr>",
                v.vol_id,
                html_escape(&v.name),
                badge,
                html_escape(&v.vol_type),
                display::format_size(v.data_bytes),
                v.vol_id,
                v.vol_id,
            ));
        }
        html.push_str("</tbody></table>");
        html
    }

    fn multi_ubi_table_html(devices: &[ubi::UbiDeviceInfo]) -> String {
        let total_vols: usize = devices.iter().map(|d| d.volumes.len()).sum();
        if total_vols == 0 {
            return "<p class=\"hint\" data-t=\"noUbiMulti\">No attached UBI volumes found (ubi0..ubi17).</p>"
                .to_string();
        }
        let mut html = String::from(
            "<table><thead><tr>\
             <th data-t=\"device\">Device</th>\
             <th data-t=\"name\">Name</th>\
             <th data-t=\"volType\">Type</th>\
             <th data-t=\"size\">Size</th>\
             <th data-t=\"sha256\">SHA-256</th>\
             <th></th></tr></thead><tbody>",
        );
        for d in devices {
            let mtd_note = d
                .info
                .mtd_num
                .map(|m| format!(" (mtd{m})"))
                .unwrap_or_default();
            for v in &d.volumes {
                let badge = if v.is_recommended_g3000t_backup() {
                    " <span class=\"badge\" data-t=\"recommended\">Recommended</span>"
                } else {
                    ""
                };
                let sha_id = format!("sha-ubi-{}-{}", d.dev_index, v.vol_id);
                html.push_str(&format!(
                    "<tr><td>ubi{}_{}{}</td><td>{}{}</td><td>{}</td><td>{}</td>\
                     <td class=\"sha-cell\"><button type=\"button\" class=\"btn-link sha-btn\" data-url=\"/api/sha256/ubi/{}/{}\" data-target=\"{sha_id}\" data-t=\"computeSha\">Compute</button> <span id=\"{sha_id}\" class=\"mono\"></span></td>\
                     <td><a data-t=\"download\" href=\"/backup/ubi/{}/{}\">Download</a></td></tr>",
                    d.dev_index,
                    v.vol_id,
                    mtd_note,
                    html_escape(&v.name),
                    badge,
                    html_escape(&v.vol_type),
                    display::format_size(v.data_bytes),
                    d.dev_index,
                    v.vol_id,
                    d.dev_index,
                    v.vol_id,
                ));
            }
        }
        html.push_str("</tbody></table>");
        html
    }

    fn no_store(response: &mut Response) {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }

    fn text_response(status: StatusCode, message: impl Into<String>) -> Response {
        let mut response = (status, message.into()).into_response();
        no_store(&mut response);
        response
    }

    fn json_message(status: StatusCode, ok: bool, message: impl Into<String>) -> Response {
        let mut response = Json(ApiMessage {
            ok,
            message: message.into(),
        })
        .into_response();
        *response.status_mut() = status;
        no_store(&mut response);
        response
    }

    fn file_response(file: tokio::fs::File, length: u64, disposition: String) -> Response {
        let stream = ReaderStream::with_capacity(file.take(length), 64 * 1024);
        let mut response = Response::new(Body::from_stream(stream));
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        response.headers_mut().insert(
            header::CONTENT_LENGTH,
            HeaderValue::from_str(&length.to_string()).expect("content-length"),
        );
        response.headers_mut().insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_str(&disposition).expect("content-disposition"),
        );
        no_store(&mut response);
        response
    }

    async fn index(State(state): State<Arc<AppState>>) -> Response {
        let board = state.board;
        let partitions = mtd::discover_partitions().unwrap_or_default();
        let kernel = install::kernel_release().unwrap_or_else(|| "unknown".to_string());

        let (ubi_table, preflash_exists, g3000t_hidden, tewa_hidden) = match board {
            BoardProfile::Tewa1108v => {
                let volumes = ubi::discover_ubi0().map(|(_, v)| v).unwrap_or_default();
                (
                    ubi_table_html(&volumes),
                    install::backup_exists(),
                    "hidden",
                    "",
                )
            }
            BoardProfile::SonyG3000t => {
                let devs = ubi::discover_all_ubi().unwrap_or_default();
                (
                    multi_ubi_table_html(&devs),
                    g3000t::live::backup_exists(),
                    "",
                    "hidden",
                )
            }
        };
        let preflash_hidden = if preflash_exists { "" } else { "hidden" };

        let page = INDEX_HTML
            .replace("{{VERSION}}", env!("CARGO_PKG_VERSION"))
            .replace("{{BUILD}}", env!("BUILD_STAMP"))
            .replace("{{BOARD_ID}}", board.cli_id())
            .replace("{{DEVICE_NAME}}", &html_escape(board.display_name()))
            .replace("{{KERNEL}}", &html_escape(&kernel))
            .replace("{{MTD_TABLE}}", &mtd_table_html_for_board(&partitions, board))
            .replace("{{UBI_TABLE}}", &ubi_table)
            .replace("{{PREFLASH_HIDDEN}}", preflash_hidden)
            .replace("{{G3000T_HIDDEN}}", g3000t_hidden)
            .replace("{{TEWA_HIDDEN}}", tewa_hidden);
        let mut response = Html(page).into_response();
        no_store(&mut response);
        response
    }

    async fn api_status(State(state): State<Arc<AppState>>) -> Response {
        let board = state.board;
        let partitions = mtd::discover_partitions().unwrap_or_default();
        let physical_mtd_count = mtd::physical_partitions(&partitions).len();
        let (ubi_avail_pebs, ubi_volume_count, backup_exists) = match board {
            BoardProfile::Tewa1108v => {
                let (avail, count) = match ubi::discover_ubi0() {
                    Ok((info, vols)) => (Some(info.avail_eraseblocks), vols.len()),
                    Err(_) => (None, 0),
                };
                (avail, count, install::backup_exists())
            }
            BoardProfile::SonyG3000t => {
                let devs = ubi::discover_all_ubi().unwrap_or_default();
                let count: usize = devs.iter().map(|d| d.volumes.len()).sum();
                let avail = devs.first().map(|d| d.info.avail_eraseblocks);
                (avail, count, g3000t::live::backup_exists())
            }
        };
        let mut response = Json(StatusResponse {
            version: env!("CARGO_PKG_VERSION").to_string(),
            build: env!("BUILD_STAMP").to_string(),
            board: board.cli_id().to_string(),
            kernel: install::kernel_release().unwrap_or_else(|| "unknown".to_string()),
            backup_exists,
            physical_mtd_count,
            ubi_volume_count,
            ubi_avail_pebs,
        })
        .into_response();
        no_store(&mut response);
        response
    }

    async fn download_mtd(Path(index): Path<u32>) -> Response {
        let partitions = match mtd::discover_partitions() {
            Ok(p) => p,
            Err(e) => {
                return text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Reading /proc/mtd failed: {e}"),
                );
            }
        };
        let Some(p) = partitions.into_iter().find(|p| p.index == index) else {
            return text_response(StatusCode::NOT_FOUND, "MTD partition not found");
        };
        if p.is_gluebi() {
            return text_response(
                StatusCode::CONFLICT,
                format!(
                    "{} is a gluebi UBI mirror; download it via /backup/ubi/{{dev}}/{{vol_id}} instead",
                    p.name
                ),
            );
        }
        let file = match tokio::fs::File::open(&p.path).await {
            Ok(f) => f,
            Err(e) => {
                return text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Opening {} failed: {e}", p.path.display()),
                );
            }
        };
        let disposition = format!(
            "attachment; filename=\"{}\"",
            download_name(&p.name, &format!("mtd{}", p.index))
        );
        file_response(file, p.size, disposition)
    }

    async fn download_ubi_dev(Path((dev_index, vol_id)): Path<(u32, i32)>) -> Response {
        let (_, volumes) = match ubi::discover_ubi(dev_index) {
            Ok(v) => v,
            Err(e) => return text_response(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
        let Some(vol) = volumes.into_iter().find(|v| v.vol_id == vol_id) else {
            return text_response(StatusCode::NOT_FOUND, "UBI volume not found");
        };
        if let Err(e) = ubi::ensure_vol_node(dev_index, vol_id) {
            return text_response(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
        let file = match tokio::fs::File::open(&vol.path).await {
            Ok(f) => f,
            Err(e) => {
                return text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Opening {} failed: {e}", vol.path.display()),
                );
            }
        };
        let disposition = format!(
            "attachment; filename=\"{}\"",
            download_name(&vol.name, &format!("ubi{dev_index}_{}", vol.vol_id))
        );
        file_response(file, vol.data_bytes, disposition)
    }

    async fn download_ubi(Path(vol_id): Path<i32>) -> Response {
        download_ubi_dev(Path((0, vol_id))).await
    }

    async fn download_pre_flash(State(state): State<Arc<AppState>>) -> Response {
        let (path, fname) = match state.board {
            BoardProfile::Tewa1108v => (install::BACKUP_PATH, install::backup_filename()),
            BoardProfile::SonyG3000t => (
                g3000t::G3000T_MTD0_BACKUP_PATH,
                "g3000t-mtd0-backup.bin".to_string(),
            ),
        };
        let Ok(meta) = tokio::fs::metadata(path).await else {
            return text_response(
                StatusCode::NOT_FOUND,
                "No pre-flash backup yet; it is created when migration starts",
            );
        };
        let file = match tokio::fs::File::open(path).await {
            Ok(f) => f,
            Err(e) => {
                return text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Opening {path} failed: {e}"),
                );
            }
        };
        let disposition = format!("attachment; filename=\"{fname}\"");
        file_response(file, meta.len(), disposition)
    }

    async fn download_pre_flash_part(Path(part): Path<String>) -> Response {
        let (path, fname) = match part.as_str() {
            "mtd0" => (g3000t::G3000T_MTD0_BACKUP_PATH, "g3000t-mtd0-backup.bin"),
            "mtd2" => (g3000t::G3000T_MTD2_BACKUP_PATH, "g3000t-mtd2-backup.bin"),
            "mtd12" => (g3000t::G3000T_MTD12_BACKUP_PATH, "g3000t-mtd12-backup.bin"),
            _ => return text_response(StatusCode::NOT_FOUND, "Unknown pre-flash backup slot"),
        };
        let Ok(meta) = tokio::fs::metadata(path).await else {
            return text_response(StatusCode::NOT_FOUND, format!("{path} not found"));
        };
        let file = match tokio::fs::File::open(path).await {
            Ok(f) => f,
            Err(e) => {
                return text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Opening {path} failed: {e}"),
                );
            }
        };
        file_response(file, meta.len(), format!("attachment; filename=\"{fname}\""))
    }

    async fn sha256_mtd(Path(index): Path<u32>) -> Response {
        let partitions = match mtd::discover_partitions() {
            Ok(p) => p,
            Err(e) => {
                return json_message(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    false,
                    format!("Reading /proc/mtd failed: {e}"),
                );
            }
        };
        let Some(p) = partitions.into_iter().find(|p| p.index == index) else {
            return json_message(StatusCode::NOT_FOUND, false, "MTD partition not found");
        };
        if p.is_gluebi() {
            return json_message(
                StatusCode::CONFLICT,
                false,
                "Gluebi MTD mirrors are skipped; use /api/sha256/ubi/{dev}/{vol_id}",
            );
        }
        let path = p.path.clone();
        let size = p.size;
        let name = p.name.clone();
        match tokio::task::spawn_blocking(move || mtd::sha256_file(&path, size)).await {
            Ok(Ok(sha256)) => {
                let mut r = Json(ShaResponse { name, size, sha256 }).into_response();
                no_store(&mut r);
                r
            }
            Ok(Err(e)) => json_message(
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
                format!("Hashing failed: {e}"),
            ),
            Err(e) => json_message(
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
                format!("Task error: {e}"),
            ),
        }
    }

    async fn sha256_ubi_dev(Path((dev_index, vol_id)): Path<(u32, i32)>) -> Response {
        let (_, volumes) = match ubi::discover_ubi(dev_index) {
            Ok(v) => v,
            Err(e) => return json_message(StatusCode::INTERNAL_SERVER_ERROR, false, e),
        };
        let Some(vol) = volumes.into_iter().find(|v| v.vol_id == vol_id) else {
            return json_message(StatusCode::NOT_FOUND, false, "UBI volume not found");
        };
        let path = vol.path.clone();
        let size = vol.data_bytes;
        let name = vol.name.clone();
        match tokio::task::spawn_blocking(move || {
            ubi::ensure_vol_node(dev_index, vol_id)
                .map_err(std::io::Error::other)?;
            ubi::sha256_volume(&path, size)
        })
        .await
        {
            Ok(Ok(sha256)) => {
                let mut r = Json(ShaResponse { name, size, sha256 }).into_response();
                no_store(&mut r);
                r
            }
            Ok(Err(e)) => json_message(
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
                format!("Hashing failed: {e}"),
            ),
            Err(e) => json_message(
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
                format!("Task error: {e}"),
            ),
        }
    }

    async fn sha256_ubi(Path(vol_id): Path<i32>) -> Response {
        sha256_ubi_dev(Path((0, vol_id))).await
    }

    async fn api_flash(State(state): State<Arc<AppState>>, mut multipart: Multipart) -> Response {
        let mut upload = None;
        let mut stage1 = None;
        let mut force_otp = false;

        loop {
            let field = match multipart.next_field().await {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(e) => {
                    return json_message(
                        StatusCode::BAD_REQUEST,
                        false,
                        format!("Parsing upload failed: {e}"),
                    );
                }
            };
            match field.name() {
                Some("image") => match field.bytes().await {
                    Ok(data) if !data.is_empty() => upload = Some(data.to_vec()),
                    Ok(_) => {}
                    Err(e) => {
                        return json_message(
                            StatusCode::BAD_REQUEST,
                            false,
                            format!("Reading uploaded u-boot.bin failed: {e}"),
                        );
                    }
                },
                Some("stage1") => match field.bytes().await {
                    Ok(data) if !data.is_empty() => stage1 = Some(data.to_vec()),
                    Ok(_) => {}
                    Err(e) => {
                        return json_message(
                            StatusCode::BAD_REQUEST,
                            false,
                            format!("Reading uploaded stage1.bin failed: {e}"),
                        );
                    }
                },
                Some("force_otp_unverified") => {
                    if let Ok(text) = field.text().await {
                        force_otp = matches!(text.trim(), "1" | "true" | "on" | "yes");
                    }
                }
                _ => {}
            }
        }

        let Some(upload) = upload.filter(|d| !d.is_empty()) else {
            return json_message(
                StatusCode::BAD_REQUEST,
                false,
                "Select u-boot.bin first",
            );
        };
        if BUSY
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return json_message(
                StatusCode::CONFLICT,
                false,
                "Another flash, rollback, or reboot operation is already running",
            );
        }

        let board = state.board;
        let resp = match board {
            BoardProfile::Tewa1108v => {
                let res = tokio::task::spawn_blocking(move || install::install(&upload)).await;
                match res {
                    Ok(Ok(report)) => {
                        let mut r = Json(report).into_response();
                        no_store(&mut r);
                        r
                    }
                    Ok(Err(err)) => json_message(StatusCode::BAD_REQUEST, false, err),
                    Err(err) => json_message(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        false,
                        format!("Migration task exited unexpectedly: {err}"),
                    ),
                }
            }
            BoardProfile::SonyG3000t => {
                let res = tokio::task::spawn_blocking(move || {
                    g3000t::live::install(&upload, stage1.as_deref(), force_otp)
                })
                .await;
                match res {
                    Ok(Ok(report)) => {
                        let mut r = Json(report).into_response();
                        no_store(&mut r);
                        r
                    }
                    Ok(Err(err)) => json_message(StatusCode::BAD_REQUEST, false, err),
                    Err(err) => json_message(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        false,
                        format!("G3000T migration task exited unexpectedly: {err}"),
                    ),
                }
            }
        };
        BUSY.store(false, Ordering::Release);
        resp
    }

    async fn api_rollback(State(state): State<Arc<AppState>>) -> Response {
        if BUSY
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return json_message(
                StatusCode::CONFLICT,
                false,
                "Another operation is already running",
            );
        }
        let resp = match state.board {
            BoardProfile::Tewa1108v => {
                let res = tokio::task::spawn_blocking(install::rollback).await;
                match res {
                    Ok(Ok(report)) => {
                        let mut r = Json(report).into_response();
                        no_store(&mut r);
                        r
                    }
                    Ok(Err(err)) => json_message(StatusCode::BAD_REQUEST, false, err),
                    Err(err) => json_message(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        false,
                        format!("Rollback task exited unexpectedly: {err}"),
                    ),
                }
            }
            BoardProfile::SonyG3000t => {
                let res = tokio::task::spawn_blocking(g3000t::live::rollback).await;
                match res {
                    Ok(Ok(report)) => {
                        let mut r = Json(report).into_response();
                        no_store(&mut r);
                        r
                    }
                    Ok(Err(err)) => json_message(StatusCode::BAD_REQUEST, false, err),
                    Err(err) => json_message(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        false,
                        format!("G3000T rollback task exited unexpectedly: {err}"),
                    ),
                }
            }
        };
        BUSY.store(false, Ordering::Release);
        resp
    }

    fn do_reboot_now() -> io::Result<()> {
        unsafe {
            libc::sync();
            if libc::reboot(libc::RB_AUTOBOOT) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    async fn api_reboot() -> Response {
        if unsafe { libc::geteuid() } != 0 {
            return json_message(
                StatusCode::FORBIDDEN,
                false,
                "Reboot requires root privileges",
            );
        }
        if BUSY
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return json_message(
                StatusCode::CONFLICT,
                false,
                "Cannot reboot while an operation is in progress",
            );
        }
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(800)).await;
            if let Err(err) = do_reboot_now() {
                eprintln!("Reboot failed: {err}");
                BUSY.store(false, Ordering::Release);
            }
        });
        json_message(StatusCode::OK, true, "Reboot scheduled")
    }

    fn parse_args() -> Result<Command, String> {
        let mut listen = "0.0.0.0:3333".to_string();
        let mut listen_explicit = false;
        let mut board: Option<BoardProfile> = None;
        let mut check = false;
        let mut dry_run = false;
        let mut uninstall = false;
        let mut install_path: Option<PathBuf> = None;
        let mut stage1_path: Option<PathBuf> = None;
        let mut force_otp_unverified = false;
        let mut no_reboot = false;
        let mut set_bootflag: Option<BootflagAction> = None;
        let mut set_env: Vec<(String, String)> = Vec::new();

        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--listen" => {
                    listen = args
                        .next()
                        .ok_or_else(|| "--listen requires <addr:port>".to_string())?;
                    listen_explicit = true;
                }
                "--board" => {
                    let b = args
                        .next()
                        .ok_or_else(|| "--board requires <tewa-1108v|sony-g3000t>".to_string())?;
                    board = Some(BoardProfile::from_cli_str(&b)?);
                }
                "--check" => check = true,
                "--dry-run" => dry_run = true,
                "--install" => {
                    let p = args
                        .next()
                        .ok_or_else(|| "--install requires <u-boot.bin>".to_string())?;
                    install_path = Some(PathBuf::from(p));
                }
                "--set-env" => {
                    let assignment = args
                        .next()
                        .ok_or_else(|| "--set-env requires KEY=VALUE (identity key; repeatable)".to_string())?;
                    let Some((key, value)) = assignment.split_once('=') else {
                        return Err(format!("--set-env expects KEY=VALUE, got {assignment:?}"));
                    };
                    set_env.push((key.to_string(), value.to_string()));
                }
                "--stage1" => {
                    let p = args
                        .next()
                        .ok_or_else(|| "--stage1 requires <stage1.bin>".to_string())?;
                    stage1_path = Some(PathBuf::from(p));
                }
                "--force-otp-unverified" => force_otp_unverified = true,
                "--set-bootflag" => {
                    let mode = args.next().ok_or_else(|| {
                        "--set-bootflag requires <slot1|slot2|try1|try2>".to_string()
                    })?;
                    set_bootflag = Some(BootflagAction::from_cli_str(&mode)?);
                }
                "--uninstall" => uninstall = true,
                "--no-reboot" => no_reboot = true,
                "--version" | "-V" => {
                    println!("{}", build_identity());
                    std::process::exit(0);
                }
                "--help" | "-h" => {
                    println!(
                        "usage: bcm685xx-migration-tools [options]\n\n  \
                         --board <profile>      force board profile (tewa-1108v | sony-g3000t; default auto)\n  \
                         --listen <addr:port>   start Web wizard (default 0.0.0.0:3333)\n  \
                         --check                inspect MTD/NVRAM/loader/bootflag/UBI state (read-only)\n  \
                         --dry-run              validate image & plan without writing\n  \
                         --install <u-boot.bin> install dual-boot U-Boot\n  \
                         --stage1 <stage1.bin>  (Sony G3000T) unsecure mtd0 Stage-1 (splices live NVRAM)\n  \
                         --force-otp-unverified (Sony G3000T) proceed when /dev/otp cannot be auto-verified\n  \
                         --set-bootflag <mode>  (Sony G3000T) safely set mtd12 bootflag (slot1|slot2|try1|try2)\n  \
                         --set-env KEY=VALUE    (TEWA-1108V only) update an identity key in loader uEnv; repeatable\n  \
                         --uninstall            restore stock boot path (TEWA PEB 5->2 or G3000T rollback)\n  \
                         --no-reboot            do not reboot after --install\n  \
                         --version              print version and build stamp"
                    );
                    std::process::exit(0);
                }
                other if dry_run && install_path.is_none() && !other.starts_with('-') => {
                    install_path = Some(PathBuf::from(other));
                }
                _ => return Err(format!("Unknown argument: {arg}")),
            }
        }

        if !set_env.is_empty() {
            if check
                || dry_run
                || uninstall
                || install_path.is_some()
                || stage1_path.is_some()
                || set_bootflag.is_some()
                || listen_explicit
                || no_reboot
                || force_otp_unverified
                || board.is_some()
            {
                return Err("--set-env cannot be combined with other operation flags".to_string());
            }
            return Ok(Command::SetEnv { patches: set_env });
        }
        if let Some(action) = set_bootflag {
            return Ok(Command::SetBootflag { action });
        }
        if check {
            return Ok(Command::Check { board });
        }
        if dry_run {
            return Ok(Command::DryRun {
                board,
                uboot: install_path,
                stage1: stage1_path,
                force_otp_unverified,
            });
        }
        if uninstall {
            if install_path.is_some() {
                return Err("--uninstall cannot be combined with --install".to_string());
            }
            return Ok(Command::Uninstall { board });
        }
        if let Some(uboot) = install_path {
            return Ok(Command::Install {
                board,
                uboot,
                stage1: stage1_path,
                force_otp_unverified,
                no_reboot,
            });
        }
        Ok(Command::Serve { listen, board })
    }

    pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
        let cmd = parse_args()?;
        println!("{}", build_identity());
        match cmd {
            Command::SetEnv { patches } => {
                let profile = BoardProfile::detect_live(None)?;
                if profile != BoardProfile::Tewa1108v {
                    return Err("--set-env is only supported on TEWA-1108V".to_string());
                }
                let report = install::set_env(&patches)?;
                println!("{}", report.message);
                Ok(())
            }
            Command::SetBootflag { action } => {
                let report = g3000t::live::set_bootflag(action)?;
                println!("{}", report.message);
                Ok(())
            }
            Command::Check { board } => {
                let profile = BoardProfile::detect_live(board)?;
                match profile {
                    BoardProfile::Tewa1108v => print!("{}", install::check_system()?),
                    BoardProfile::SonyG3000t => print!("{}", g3000t::live::check_system()?),
                }
                Ok(())
            }
            Command::DryRun {
                board,
                uboot,
                stage1,
                force_otp_unverified,
            } => {
                let profile = BoardProfile::detect_live(board)?;
                let uboot_data = match uboot {
                    Some(p) => Some(std::fs::read(&p).map_err(|e| {
                        format!("Reading {} failed: {e}", p.display())
                    })?),
                    None => None,
                };
                match profile {
                    BoardProfile::Tewa1108v => {
                        print!("{}", install::dry_run(uboot_data.as_deref())?);
                    }
                    BoardProfile::SonyG3000t => {
                        let stage1_data = match stage1 {
                            Some(p) => Some(std::fs::read(&p).map_err(|e| {
                                format!("Reading {} failed: {e}", p.display())
                            })?),
                            None => None,
                        };
                        print!(
                            "{}",
                            g3000t::live::dry_run(
                                uboot_data.as_deref(),
                                stage1_data.as_deref(),
                                force_otp_unverified
                            )?
                        );
                    }
                }
                Ok(())
            }
            Command::Install {
                board,
                uboot,
                stage1,
                force_otp_unverified,
                no_reboot,
            } => {
                let profile = BoardProfile::detect_live(board)?;
                let uboot_data = std::fs::read(&uboot)
                    .map_err(|e| format!("Reading {} failed: {e}", uboot.display()))?;
                match profile {
                    BoardProfile::Tewa1108v => {
                        let report = install::install(&uboot_data)?;
                        println!("{}", report.message);
                        println!("U-Boot SHA-256: {}", report.uboot_sha256);
                        println!("Backup SHA-256: {}", report.backup_sha256);
                    }
                    BoardProfile::SonyG3000t => {
                        let stage1_data = match stage1 {
                            Some(p) => Some(std::fs::read(&p).map_err(|e| {
                                format!("Reading {} failed: {e}", p.display())
                            })?),
                            None => None,
                        };
                        let report = g3000t::live::install(
                            &uboot_data,
                            stage1_data.as_deref(),
                            force_otp_unverified,
                        )?;
                        println!("{}", report.message);
                        println!("U-Boot SHA-256: {}", report.uboot_sha256);
                        println!("filestruct_cfe SHA-256: {}", report.filestruct_cfe_sha256);
                        println!("mtd0 backup SHA-256: {}", report.mtd0_backup_sha256);
                        println!("mtd2 backup SHA-256: {}", report.mtd2_backup_sha256);
                        println!("mtd12 backup SHA-256: {}", report.mtd12_backup_sha256);
                    }
                }
                if no_reboot {
                    println!("--no-reboot specified; reboot manually when ready.");
                } else {
                    println!("Rebooting in 2 seconds...");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    do_reboot_now()?;
                }
                Ok(())
            }
            Command::Uninstall { board } => {
                let profile = BoardProfile::detect_live(board)?;
                match profile {
                    BoardProfile::Tewa1108v => {
                        let report = install::uninstall()?;
                        println!("{}", report.message);
                    }
                    BoardProfile::SonyG3000t => {
                        let report = g3000t::live::rollback()?;
                        println!("{}", report.message);
                    }
                }
                Ok(())
            }
            Command::Serve { listen, board } => {
                let profile =
                    BoardProfile::detect_live(board).unwrap_or(BoardProfile::Tewa1108v);
                if unsafe { libc::geteuid() } != 0 {
                    eprintln!("warning: not running as root; flashing and rollback will be refused");
                }
                let state = Arc::new(AppState { board: profile });
                let app = Router::new()
                    .route("/", get(index))
                    .route("/api/status", get(api_status))
                    .route("/backup/pre-flash", get(download_pre_flash))
                    .route("/backup/pre-flash/{part}", get(download_pre_flash_part))
                    .route("/backup/mtd/{index}", get(download_mtd))
                    .route("/backup/ubi/{vol_id}", get(download_ubi))
                    .route("/backup/ubi/{dev}/{vol_id}", get(download_ubi_dev))
                    .route("/api/sha256/mtd/{index}", get(sha256_mtd))
                    .route("/api/sha256/ubi/{vol_id}", get(sha256_ubi))
                    .route("/api/sha256/ubi/{dev}/{vol_id}", get(sha256_ubi_dev))
                    .route("/api/flash", post(api_flash))
                    .route("/api/rollback", post(api_rollback))
                    .route("/api/reboot", post(api_reboot))
                    .with_state(state)
                    .layer(DefaultBodyLimit::max(MAX_UPLOAD_SIZE));
                let listener = tokio::net::TcpListener::bind(&listen).await?;
                println!(
                    "{} migration tools listening on http://{listen}",
                    profile.display_name()
                );
                axum::serve(listener, app).await?;
                Ok(())
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn part(index: u32, name: &str, mtd_type: &str) -> mtd::Partition {
            mtd::Partition {
                index,
                name: name.to_string(),
                size: 0x20_0000,
                erase_size: 0x2_0000,
                offset: Some(0),
                flags: Some(mtd::MTD_WRITEABLE),
                mtd_type: Some(mtd_type.to_string()),
                path: PathBuf::from(format!("/dev/mtd{index}")),
            }
        }

        #[test]
        fn mtd_table_skips_gluebi_mirrors() {
            let html = mtd_table_html(&[
                part(1, "loader", "nand"),
                part(2, "image", "nand"),
                part(3, "rootfs2", "ubi"),
            ]);
            assert!(html.contains("/backup/mtd/1"));
            assert!(html.contains("/backup/mtd/2"));
            assert!(!html.contains("/backup/mtd/3"));
            assert!(!html.contains("rootfs2"));
        }

        #[test]
        fn ubi_table_highlights_factory_volumes() {
            let vol = |vol_id: i32, name: &str| ubi::UbiVolume {
                vol_id,
                name: name.to_string(),
                vol_type: "dynamic".to_string(),
                data_bytes: 1024,
                reserved_ebs: 1,
                path: PathBuf::from(format!("/dev/ubi0_{vol_id}")),
            };
            let html = ubi_table_html(&[vol(6, "rootfs2"), vol(13, "bob"), vol(5, "bootfs2")]);
            assert!(html.contains("/backup/ubi/6"));
            assert!(html.contains("/backup/ubi/13"));
            assert!(html.contains("Recommended"));
        }

        #[test]
        fn multi_ubi_table_renders_g3000t_devices() {
            let d0 = ubi::UbiDeviceInfo {
                dev_index: 0,
                dev_path: PathBuf::from("/dev/ubi0"),
                info: ubi::UbiInfo {
                    leb_size: 126_976,
                    avail_eraseblocks: 10,
                    total_eraseblocks: 400,
                    bad_peb_count: 0,
                    mtd_num: Some(10),
                },
                volumes: vec![ubi::UbiVolume {
                    vol_id: 10,
                    name: "filestruct_full.bin".to_string(),
                    vol_type: "static".to_string(),
                    data_bytes: 3_138_928,
                    reserved_ebs: 25,
                    path: PathBuf::from("/dev/ubi0_10"),
                }],
            };
            let d2 = ubi::UbiDeviceInfo {
                dev_index: 2,
                dev_path: PathBuf::from("/dev/ubi2"),
                info: ubi::UbiInfo {
                    leb_size: 126_976,
                    avail_eraseblocks: 5,
                    total_eraseblocks: 40,
                    bad_peb_count: 0,
                    mtd_num: Some(14),
                },
                volumes: vec![ubi::UbiVolume {
                    vol_id: 0,
                    name: "sc_ft_data".to_string(),
                    vol_type: "dynamic".to_string(),
                    data_bytes: 2_793_472,
                    reserved_ebs: 32,
                    path: PathBuf::from("/dev/ubi2_0"),
                }],
            };
            let html = multi_ubi_table_html(&[d0, d2]);
            assert!(html.contains("/backup/ubi/0/10"));
            assert!(html.contains("/backup/ubi/2/0"));
            assert!(html.contains("sc_ft_data"));
            assert!(html.contains("Recommended"));
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    linux_app::run().await
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("bcm685xx-migration-tools requires Linux MTD/UBI character devices");
}
