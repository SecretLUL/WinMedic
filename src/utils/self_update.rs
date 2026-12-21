//! Replacing the running WinMedic executable with a newer release.
//!
//! Downloading is the easy half. The binary this module puts on disk is the one
//! the user launches next — very often as Administrator — so it has to *prove*
//! it is the artifact the release published before it is allowed anywhere near
//! that path. The order here is therefore fixed and has no shortcut:
//!
//! 1. fetch the release `.exe` into a staging file, in an admin-only folder
//!    when elevated and beside the current one otherwise,
//! 2. fetch the `.sha256` the release workflow publishes alongside it,
//! 3. hash the staged bytes and require the two to agree,
//! 4. reject a download whose Authenticode signature Windows itself rejects,
//! 5. only then swap it into place.
//!
//! Any failure before step 5 leaves the installed binary byte-for-byte
//! untouched and the staging file deleted, and the caller falls back to the
//! browser download — see [`crate::app::confirm`].
//!
//! What the checksum does and does not buy is worth stating plainly: it is
//! fetched over the same channel as the binary, from the same host, so it
//! proves the download is intact and matches what the release *says*, not that
//! the release itself is trustworthy. WinMedic ships unsigned today, so the
//! Authenticode check in step 4 can only reject a *broken* signature; once the
//! project has a code-signing certificate it becomes the check that closes that
//! gap. [`SignatureStatus`] reports which of the two happened so the UI can say
//! so rather than implying a guarantee that is not there.
//!
//! The swap itself is the standard Windows dance. A running image can be
//! renamed but neither deleted nor overwritten, so the current executable moves
//! aside to `<name>.old-<tag>`, the staged file takes its place, and the new
//! version deletes the retired image once the process that ran it has exited
//! ([`sweep_leftovers_beside_current_exe`]). A file still named after its
//! release takes the new release's name on the way ([`install_target`]).

use crate::utils::acl::{self, Part};
use crate::utils::admin;
use crate::utils::cmd::{CommandRunner, SystemCommandRunner, ps_single_quoted};
use crate::utils::updater::{
    CURL_NO_CONFIG, GITHUB_RELEASE_DOWNLOAD_PREFIX, GITHUB_USER_AGENT, MAX_UPDATE_BYTES, SemVer,
    UpdateDownload, is_safe_asset_name, is_safe_download_url, parse_sha256_manifest,
};

use sha2::{Digest, Sha256};
use std::collections::hash_map::RandomState;
use std::fmt::Write as _;
use std::fs;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::mpsc::UnboundedSender;

/// The checksum manifest is one short line. Anything bigger is not one, and
/// this is the ceiling handed to curl for that download.
pub const MAX_CHECKSUM_BYTES: u64 = 4 * 1024;

/// Marker the Authenticode script prints, so the Rust side never has to match
/// on Windows' localized status text. Mirrors the same trick in
/// [`crate::safety::restore_point`].
const SIGNATURE_MARKER: &str = "WINMEDIC_SIG:";

/// Infix of a staged download: `winmedic.exe.new-v0.3.3`.
const STAGING_INFIX: &str = ".new-";

/// Infix of a binary an update replaced: `winmedic.exe.old-v0.3.3`.
const RETIRED_INFIX: &str = ".old-";

/// Why an in-place update did not happen.
///
/// The variants exist because the fallback message has to be truthful about
/// *which* step refused: "the download could not be verified" and "the download
/// could not be written" are very different things to read when deciding
/// whether to trust the release page instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateFailure {
    /// This build has no access to the in-place updater. Only an app built with
    /// the inert [`SelfUpdateService`] reports this — see
    /// [`SelfUpdateService::inert`].
    NotRequested,
    /// Where the running executable lives, or where its staging files would go,
    /// could not be worked out.
    Environment(String),
    /// The bytes never arrived: curl failed, timed out, or wrote nothing.
    Download(String),
    /// The bytes arrived and are not what the release says they are. The one
    /// variant that means "someone may be lying to you" rather than "something
    /// went wrong".
    Verification(String),
    /// The download is genuine; putting it in place failed.
    Install(String),
}

impl UpdateFailure {
    /// A short tag for the audit log.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::NotRequested => "NOT_REQUESTED",
            Self::Environment(_) => "ENVIRONMENT",
            Self::Download(_) => "DOWNLOAD",
            Self::Verification(_) => "VERIFICATION",
            Self::Install(_) => "INSTALL",
        }
    }

    /// What to tell the user, phrased so it can follow "the update was not
    /// installed because ...".
    pub fn reason(&self) -> String {
        match self {
            Self::NotRequested => "this build has no access to the in-place updater".to_string(),
            Self::Environment(detail)
            | Self::Download(detail)
            | Self::Verification(detail)
            | Self::Install(detail) => detail.clone(),
        }
    }

    /// Whether the download failed to prove it is the release's own artifact.
    ///
    /// Worth separating from the rest: every other variant is an accident,
    /// while this one is the case the whole verification step exists for.
    pub fn is_verification_failure(&self) -> bool {
        matches!(self, Self::Verification(_))
    }
}

/// What Authenticode says about a downloaded binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureStatus {
    /// Windows accepted the signature. The string is the signer's subject.
    Valid(String),
    /// The file carries no signature at all. WinMedic ships unsigned, so this
    /// is today's expected answer — not a failure, but not a guarantee either.
    Unsigned,
    /// A signature is present and Windows rejected it. Treated as fatal: a
    /// broken signature says more than a matching checksum does.
    Invalid(String),
    /// The question could not be asked (PowerShell unavailable, file format not
    /// understood). Not fatal — the checksum has already been verified by the
    /// time this runs.
    Unknown(String),
}

impl SignatureStatus {
    /// One line for the status bar and the audit log.
    pub fn summary(&self) -> String {
        match self {
            Self::Valid(subject) if subject.is_empty() => {
                "Authenticode signature valid".to_string()
            }
            Self::Valid(subject) => format!("Authenticode signature valid ({})", subject),
            Self::Unsigned => "unsigned (WinMedic ships without a code-signing certificate; \
                 the SHA256 checksum is the only guarantee)"
                .to_string(),
            Self::Invalid(status) => format!("Authenticode signature rejected: {}", status),
            Self::Unknown(detail) => format!("signature not checked: {}", detail),
        }
    }
}

/// Map the Authenticode script's marker line onto a status.
///
/// Rejects output containing more than one `WINMEDIC_SIG:` marker line as
/// [`SignatureStatus::Invalid`] so an untrusted certificate whose X.509
/// Subject embeds a newline and a forged `WINMEDIC_SIG:Valid|...` line can
/// never spoof a valid signature.
pub fn parse_signature_output(output: &str) -> SignatureStatus {
    let markers: Vec<&str> = output
        .split(['\r', '\n'])
        .filter_map(|line| line.trim().strip_prefix(SIGNATURE_MARKER))
        .collect();

    let line = match markers.as_slice() {
        [] => {
            return SignatureStatus::Unknown(
                "Get-AuthenticodeSignature printed no recognisable status".to_string(),
            );
        }
        [only] => *only,
        _ => {
            return SignatureStatus::Invalid(
                "multiple signature markers in Authenticode output".to_string(),
            );
        }
    };

    let (status, subject) = line.split_once('|').unwrap_or((line, ""));
    match status.trim() {
        "Valid" => SignatureStatus::Valid(subject.trim().to_string()),
        "NotSigned" => SignatureStatus::Unsigned,
        // `UnknownError` is PowerShell's name for every trust failure that
        // has none of its own: a chain that ends in a root Windows does not
        // trust, a certificate that has expired or was revoked. The file
        // then has a signer, and the script prints its subject. It was read
        // as "Windows could not answer" and installed as "not checked",
        // while the docs say a signature Windows rejects is refused.
        "UnknownError" if !subject.trim().is_empty() => {
            SignatureStatus::Invalid(format!("UnknownError, signed by {}", subject.trim()))
        }
        // Windows understood the question but could not answer it. The checksum
        // has already passed at this point, so this is reported, not fatal.
        "" | "UnknownError" | "NotSupportedFileFormat" => SignatureStatus::Unknown(format!(
            "Get-AuthenticodeSignature returned '{}'",
            status.trim()
        )),
        // HashMismatch, NotTrusted, Incompatible: a signature exists and does
        // not hold up.
        other => SignatureStatus::Invalid(other.to_string()),
    }
}

/// What an install in flight reports to whoever shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallProgress {
    /// A step has begun. The text is the status line.
    Step(String),
    /// How much of the binary is on disk, and how large the release says it
    /// is: `0` when it does not say.
    Downloaded { received: u64, total: u64 },
}

/// How often the size of the file being downloaded is read. Five times a
/// second moves a progress bar evenly and costs one file lookup each.
const DOWNLOAD_TICK: Duration = Duration::from_millis(200);

/// One file to fetch onto disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchRequest {
    pub url: String,
    pub dest: PathBuf,
    /// Ceiling handed to curl, so an oversized response is abandoned mid-flight
    /// rather than after it has filled the disk.
    pub max_bytes: u64,
    pub timeout: Duration,
}

/// A future produced by a [`Fetcher`].
pub type FetchFuture = Pin<Box<dyn Future<Output = Result<(), UpdateFailure>> + Send>>;

/// How this module gets a URL onto disk.
///
/// A seam rather than a direct `curl.exe` call, so the part that decides whether
/// a binary may replace the running one can be tested end to end without a
/// network: a test installs a fetcher that writes known bytes — including
/// deliberately wrong ones — and asserts that the wrong ones never get
/// installed.
#[derive(Debug, Clone, Copy)]
pub struct Fetcher(fn(FetchRequest) -> FetchFuture);

impl Fetcher {
    /// The real thing: `curl.exe`, which every supported Windows build ships.
    pub fn curl() -> Self {
        fn fetch(request: FetchRequest) -> FetchFuture {
            Box::pin(async move {
                let runner = SystemCommandRunner::new();
                curl_download(&runner, &request).await
            })
        }
        Self(fetch)
    }

    /// Build a fetcher from a plain function. Exists for tests.
    pub fn from_fn(f: fn(FetchRequest) -> FetchFuture) -> Self {
        Self(f)
    }

    pub async fn get(&self, request: FetchRequest) -> Result<(), UpdateFailure> {
        (self.0)(request).await
    }
}

/// Fetch `request.url` to `request.dest` with curl.
///
/// The allow-list is re-applied here rather than trusted from upstream: this is
/// the function that actually hands a URL to a process, and it is `pub` so a
/// future caller could reach it with a URL that never passed through
/// [`crate::utils::updater::pick_update_download`].
pub async fn curl_download(
    runner: &dyn CommandRunner,
    request: &FetchRequest,
) -> Result<(), UpdateFailure> {
    if !is_safe_download_url(&request.url) {
        return Err(UpdateFailure::Verification(format!(
            "refused to download from an address outside {}: {}",
            GITHUB_RELEASE_DOWNLOAD_PREFIX, request.url
        )));
    }
    let Some(dest) = request.dest.to_str() else {
        return Err(UpdateFailure::Environment(format!(
            "the download path is not valid UTF-8: {}",
            request.dest.display()
        )));
    };

    // Refuse to overwrite or remove a symlink/reparse point planted at `dest`.
    if is_reparse_point(&request.dest) {
        return Err(UpdateFailure::Verification(format!(
            "refused to download into a link or junction at {}",
            request.dest.display()
        )));
    }

    // A partial file from an abandoned attempt would otherwise be hashed as
    // though curl had just written it.
    let _ = fs::remove_file(&request.dest);

    let max_time = request.timeout.as_secs().max(1).to_string();
    let max_filesize = request.max_bytes.to_string();
    let user_agent = format!("User-Agent: {}", GITHUB_USER_AGENT);
    let args = [
        CURL_NO_CONFIG,
        // Disable URL globbing (`{...}` / `[...]`) so release URLs are always
        // fetched verbatim as a single URL.
        "-g",
        // Silent, but still report transport errors, and treat an HTTP error
        // as a failure instead of writing the error page to disk as if it were
        // the binary.
        "-sSf",
        // Release asset URLs redirect to GitHub's asset CDN...
        "-L",
        // ...and every hop of that redirect chain has to stay HTTPS. Without
        // --proto-redir a redirect could downgrade the transfer to plain HTTP.
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
        &max_time,
        "--max-filesize",
        &max_filesize,
        "-H",
        &user_agent,
        "-o",
        dest,
        "--",
        &request.url,
    ];

    // The process gets a little longer than the transfer budget it was given,
    // so a curl that honours --max-time reports its own error rather than being
    // killed and reported as a generic timeout.
    let output = runner
        .run("curl.exe", &args, request.timeout + Duration::from_secs(5))
        .await
        .map_err(UpdateFailure::Download)?;

    if !output.success {
        let _ = fs::remove_file(&request.dest);
        let detail = output.stderr.trim();
        return Err(UpdateFailure::Download(format!(
            "curl could not download {} (exit {}){}",
            request.url,
            output
                .exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "?".to_string()),
            if detail.is_empty() {
                String::new()
            } else {
                format!(": {}", detail)
            }
        )));
    }

    Ok(())
}

/// Everything an in-place install needs to know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallPlan {
    pub download: UpdateDownload,
    /// The executable to replace — normally the running one.
    pub exe: PathBuf,
    /// Release tag, used to name the staging and retired files.
    pub tag: String,
    /// Budget for each individual transfer.
    pub timeout: Duration,
}

impl InstallPlan {
    /// Target the running executable.
    ///
    /// Canonicalizes the executable path so a WinGet link
    /// (`...\WinGet\Links\winmedic.exe`) resolves to its package binary under
    /// `...\WinGet\Packages\...\winmedic.exe`, allowing WinGet detection and
    /// in-place replacement of the actual binary instead of the link.
    pub fn for_current_exe(
        download: UpdateDownload,
        tag: &str,
        timeout: Duration,
    ) -> Result<Self, UpdateFailure> {
        let raw = std::env::current_exe().map_err(|e| {
            UpdateFailure::Environment(format!(
                "could not work out where WinMedic is installed: {}",
                e
            ))
        })?;
        let exe = canonicalize_install_exe(&raw);
        Ok(Self {
            download,
            exe,
            tag: tag.to_string(),
            timeout,
        })
    }
}

/// Resolve symlinks/junctions on `exe` and strip any `\\?\` verbatim prefix.
fn canonicalize_install_exe(exe: &Path) -> PathBuf {
    std::fs::canonicalize(exe)
        .map(|resolved| acl::plain(&resolved))
        .unwrap_or_else(|_| exe.to_path_buf())
}

/// A completed update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledUpdate {
    /// The path that now holds the new binary — the one the user launches.
    pub installed: PathBuf,
    /// The path the replaced binary had. Differs from [`Self::installed`] when
    /// the file took the new release's name.
    pub replaced: PathBuf,
    /// Where the replaced image was parked. Still mapped by the running
    /// process, so the new version deletes it once that process has exited
    /// ([`sweep_leftovers_beside_current_exe`]).
    pub retired: PathBuf,
    /// The digest the download and the release's manifest agreed on.
    pub sha256: String,
    pub signature: SignatureStatus,
}

/// Download, verify and install the release described by `plan`.
///
/// On any error the installed binary is exactly as it was and no staged file
/// survives.
pub async fn install(
    fetch: Fetcher,
    runner: &dyn CommandRunner,
    plan: &InstallPlan,
    progress: Option<&UnboundedSender<InstallProgress>>,
) -> Result<InstalledUpdate, UpdateFailure> {
    let (staged, manifest, staging_guard) = prepare_staging_paths(plan)?;
    let require_admin_acl = staging_guard.is_some();
    let retired = sibling(&plan.exe, RETIRED_INFIX, &plan.tag)?;

    let result = stage_verify_and_swap(
        fetch,
        runner,
        plan,
        &staged,
        &manifest,
        &retired,
        require_admin_acl,
        progress,
    )
    .await;

    // The staged file and manifest have served their purpose either way:
    // bytes are streamed from the locked staging handle into the target on
    // success, and rejected downloads must never survive on disk.
    let _ = fs::remove_file(&manifest);
    let _ = fs::remove_file(&staged);
    drop(staging_guard);
    result
}

/// Keeps the admin staging directory and its parent (`%ProgramData%\WinMedic`)
/// open without `FILE_SHARE_DELETE` for the entire lifetime of an elevated
/// self-update so no unprivileged process can rename, delete, or retarget
/// either directory during download or verification.
struct StagingGuard {
    #[cfg(windows)]
    _parent: fs::File,
    #[cfg(windows)]
    _dir: fs::File,
}

/// Choose unpredictable staging paths for the binary and its checksum manifest.
///
/// When running elevated, staging happens inside an admin-only directory
/// (`%ProgramData%\WinMedic\staging`) whose ACL and parent ACL are verified on
/// open non-following handles held without `FILE_SHARE_DELETE` so no
/// medium-integrity process can plant symlinks, rename the parent, or tamper
/// with files during download. When running unelevated (e.g. unit tests), a
/// unique random sibling path beside `plan.exe` is used instead.
fn prepare_staging_paths(
    plan: &InstallPlan,
) -> Result<(PathBuf, PathBuf, Option<StagingGuard>), UpdateFailure> {
    let nonce = random_nonce();
    let tag = tag_slug(&plan.tag);

    #[cfg(windows)]
    if admin::is_admin() {
        let (dir, guard) = ensure_admin_staging_dir()?;
        let staged = dir.join(format!("winmedic-{tag}-{nonce}.new"));
        let manifest = with_suffix(&staged, ".sha256");
        return Ok((staged, manifest, Some(guard)));
    }

    let staged = sibling(&plan.exe, STAGING_INFIX, &format!("{tag}-{nonce}"))?;
    let manifest = with_suffix(&staged, ".sha256");
    Ok((staged, manifest, None))
}

fn random_nonce() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    hasher.write_u64(seq);
    if let Ok(dur) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        hasher.write_u128(dur.as_nanos());
    }
    format!("{:016x}", hasher.finish())
}

#[cfg(windows)]
fn open_locked_admin_dir(dir: &Path, label: &str) -> Result<(fs::File, PathBuf), UpdateFailure> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    // Explicitly omit `FILE_SHARE_DELETE` so neither `dir` nor any ancestor
    // can be renamed or deleted while the returned handle is held open.
    let handle = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)
        .map_err(|e| {
            UpdateFailure::Environment(format!(
                "could not open {label} folder {}: {e}",
                dir.display()
            ))
        })?;
    if is_handle_reparse_point(&handle) {
        return Err(UpdateFailure::Verification(format!(
            "{label} folder {} is a link or junction",
            dir.display()
        )));
    }
    let canonical = acl::final_path_of_file(&handle).map_err(|e| {
        UpdateFailure::Environment(format!(
            "could not resolve canonical path of {label} folder {}: {e}",
            dir.display()
        ))
    })?;
    if !acl::same_final_path(dir, &canonical) {
        return Err(UpdateFailure::Verification(format!(
            "{label} folder {} leads to {} through a link or junction",
            dir.display(),
            canonical.display()
        )));
    }
    if let Some(who) =
        acl::who_else_can_change_file(&handle, Part::Store).map_err(UpdateFailure::Environment)?
    {
        return Err(UpdateFailure::Verification(format!(
            "{who} can change the {label} folder {}",
            dir.display()
        )));
    }
    Ok((handle, canonical))
}

#[cfg(windows)]
fn ensure_admin_staging_dir() -> Result<(PathBuf, StagingGuard), UpdateFailure> {
    let program_data = crate::safety::reg_backup::program_data();
    ensure_admin_staging_dir_at(&program_data)
}

#[cfg(windows)]
fn ensure_admin_staging_dir_at(
    program_data: &Path,
) -> Result<(PathBuf, StagingGuard), UpdateFailure> {
    let parent = program_data.join("WinMedic");
    let dir = parent.join("staging");

    // Create, pin, and verify `WinMedic` BEFORE creating `staging` so a
    // pre-planted junction or user-owned `%ProgramData%\WinMedic` can never
    // redirect `CreateDirectoryW` into another location.
    acl::create_admin_only_dir(&parent).map_err(UpdateFailure::Environment)?;
    let (parent_handle, _parent_canonical) = open_locked_admin_dir(&parent, "staging parent")?;

    acl::create_admin_only_dir(&dir).map_err(UpdateFailure::Environment)?;
    let (dir_handle, canonical) = open_locked_admin_dir(&dir, "staging")?;

    Ok((
        canonical,
        StagingGuard {
            _parent: parent_handle,
            _dir: dir_handle,
        },
    ))
}

#[allow(clippy::too_many_arguments)]
async fn stage_verify_and_swap(
    fetch: Fetcher,
    runner: &dyn CommandRunner,
    plan: &InstallPlan,
    staged: &Path,
    manifest: &Path,
    retired: &Path,
    require_admin_acl: bool,
    progress: Option<&UnboundedSender<InstallProgress>>,
) -> Result<InstalledUpdate, UpdateFailure> {
    step(
        progress,
        format!("Downloading {}...", plan.download.binary_name),
    );
    fetch_reporting(
        fetch,
        FetchRequest {
            url: plan.download.binary_url.clone(),
            dest: staged.to_path_buf(),
            max_bytes: MAX_UPDATE_BYTES,
            timeout: plan.timeout,
        },
        plan.download.size,
        progress,
    )
    .await?;

    // Open `staged` once with FILE_SHARE_READ + FILE_FLAG_OPEN_REPARSE_POINT
    // and hold that handle locked across size validation, SHA256 hashing,
    // Authenticode verification, and writing into the final target. No other
    // process can modify, replace, or delete `staged` while this handle is
    // open, closing the TOCTOU window during PowerShell verification.
    let (mut held, downloaded) = open_staged_locked(staged, require_admin_acl)?;
    // All of it, whatever size the release stated: the bar is full now.
    report(
        progress,
        InstallProgress::Downloaded {
            received: downloaded,
            total: downloaded,
        },
    );

    step(progress, "Downloading the published checksum...");
    fetch
        .get(FetchRequest {
            url: plan.download.checksum_url.clone(),
            dest: manifest.to_path_buf(),
            max_bytes: MAX_CHECKSUM_BYTES,
            timeout: plan.timeout,
        })
        .await?;

    step(progress, "Verifying the SHA256 checksum...");
    let expected =
        read_checksum_manifest_with_acl(manifest, &plan.download.binary_name, require_admin_acl)?;
    let sha256 = verify_held(&mut held, &expected)?;

    step(progress, "Checking the Authenticode signature...");
    // `held` stays open (FILE_SHARE_READ only), so PowerShell can read the
    // exact verified bytes while nothing else can alter or swap them.
    let signature = authenticode_status(runner, staged, plan.timeout).await;
    if let SignatureStatus::Invalid(status) = &signature {
        return Err(UpdateFailure::Verification(format!(
            "the download carries an Authenticode signature that Windows rejects ({}). \
             A broken signature says more than a matching checksum does, so it is not installed",
            status
        )));
    }

    step(progress, "Installing the new binary...");
    let target = install_target(&plan.exe, &plan.download.binary_name);
    install_from_held(&plan.exe, &mut held, retired, &target)?;

    Ok(InstalledUpdate {
        installed: target,
        replaced: plan.exe.clone(),
        retired: retired.to_path_buf(),
        sha256,
        signature,
    })
}

/// Open `staged` without following reparse points and lock it against
/// concurrent writes, renames, or deletions (`FILE_SHARE_READ` only).
fn open_staged_locked(
    staged: &Path,
    require_admin_acl: bool,
) -> Result<(fs::File, u64), UpdateFailure> {
    #[cfg(not(windows))]
    let _ = require_admin_acl;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        opts.share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(staged).map_err(|e| {
        UpdateFailure::Download(format!(
            "the download produced no readable file at {}: {}",
            staged.display(),
            e
        ))
    })?;
    if is_handle_reparse_point(&file) {
        return Err(UpdateFailure::Verification(format!(
            "the staged download at {} is a link or junction",
            staged.display()
        )));
    }
    #[cfg(windows)]
    if require_admin_acl
        && let Some(who) =
            acl::who_else_can_change_file(&file, Part::File).map_err(UpdateFailure::Environment)?
    {
        return Err(UpdateFailure::Verification(format!(
            "{who} can change the staged download at {}",
            staged.display()
        )));
    }
    // curl's --max-filesize only fires when the server announced a length, so
    // the size the download actually reached is checked on the locked handle.
    let downloaded = file
        .metadata()
        .map_err(|e| {
            UpdateFailure::Download(format!(
                "the download metadata at {} could not be read: {}",
                staged.display(),
                e
            ))
        })?
        .len();
    if downloaded == 0 {
        return Err(UpdateFailure::Download(
            "the download produced an empty file".to_string(),
        ));
    }
    if downloaded > MAX_UPDATE_BYTES {
        return Err(UpdateFailure::Download(format!(
            "the download reached {} bytes, past the {} byte ceiling",
            downloaded, MAX_UPDATE_BYTES
        )));
    }
    Ok((file, downloaded))
}

fn is_reparse_point(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
}

#[cfg(windows)]
fn is_handle_reparse_point(file: &fs::File) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
    };

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        // Fail closed if attributes cannot be read.
        return true;
    }
    info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_handle_reparse_point(_file: &fs::File) -> bool {
    false
}

/// Fetch `request`, reporting how much of it is on disk while it runs.
///
/// The fetcher says nothing until it is done, and for a release binary on a
/// slow line that is minutes in which the window showed a spinner and no
/// more. curl writes the bytes into the file as they arrive, so the file's
/// size is how far the download is; nothing about the download changes.
async fn fetch_reporting(
    fetch: Fetcher,
    request: FetchRequest,
    total: u64,
    progress: Option<&UnboundedSender<InstallProgress>>,
) -> Result<(), UpdateFailure> {
    let staged = request.dest.clone();
    let download = fetch.get(request);
    if progress.is_none() {
        return download.await;
    }
    tokio::pin!(download);
    let mut tick = tokio::time::interval(DOWNLOAD_TICK);
    loop {
        tokio::select! {
            result = &mut download => return result,
            _ = tick.tick() => {
                // No file yet, before the first bytes: nothing to report.
                if let Ok(file) = fs::metadata(&staged) {
                    report(
                        progress,
                        InstallProgress::Downloaded {
                            received: file.len(),
                            total,
                        },
                    );
                }
            }
        }
    }
}

/// Read the digest the release published for `binary_name`.
pub fn read_checksum_manifest(manifest: &Path, binary_name: &str) -> Result<String, UpdateFailure> {
    read_checksum_manifest_with_acl(manifest, binary_name, false)
}

fn read_checksum_manifest_with_acl(
    manifest: &Path,
    binary_name: &str,
    require_admin_acl: bool,
) -> Result<String, UpdateFailure> {
    #[cfg(not(windows))]
    let _ = require_admin_acl;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        opts.share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = opts.open(manifest).map_err(|e| {
        UpdateFailure::Download(format!("the checksum file could not be read: {}", e))
    })?;
    if is_handle_reparse_point(&file) {
        return Err(UpdateFailure::Verification(format!(
            "the checksum file at {} is a link or junction",
            manifest.display()
        )));
    }
    #[cfg(windows)]
    if require_admin_acl
        && let Some(who) =
            acl::who_else_can_change_file(&file, Part::File).map_err(UpdateFailure::Environment)?
    {
        return Err(UpdateFailure::Verification(format!(
            "{who} can change the checksum file at {}",
            manifest.display()
        )));
    }
    let size = file
        .metadata()
        .map_err(|e| {
            UpdateFailure::Download(format!("the checksum file could not be read: {}", e))
        })?
        .len();
    if size > MAX_CHECKSUM_BYTES {
        return Err(UpdateFailure::Verification(format!(
            "the checksum file is {} bytes; a sha256sum line is under a hundred",
            size
        )));
    }

    let mut content = String::new();
    file.read_to_string(&mut content).map_err(|e| {
        UpdateFailure::Download(format!("the checksum file could not be read: {}", e))
    })?;

    parse_sha256_manifest(&content, binary_name).map_err(UpdateFailure::Verification)
}

/// Hold the staged file to the digest the release published for it.
pub fn verify_staged(staged: &Path, expected_hex: &str) -> Result<String, UpdateFailure> {
    let actual = sha256_file(staged).map_err(|e| {
        UpdateFailure::Verification(format!(
            "the download could not be read back for hashing: {}",
            e
        ))
    })?;

    check_digest(&actual, expected_hex)
}

/// Hash the already-locked staging handle and verify it against `expected_hex`.
fn verify_held(held: &mut fs::File, expected_hex: &str) -> Result<String, UpdateFailure> {
    held.seek(SeekFrom::Start(0)).map_err(|e| {
        UpdateFailure::Verification(format!(
            "the download could not be rewound for hashing: {}",
            e
        ))
    })?;
    let actual = sha256_reader(held).map_err(|e| {
        UpdateFailure::Verification(format!(
            "the download could not be read back for hashing: {}",
            e
        ))
    })?;
    check_digest(&actual, expected_hex)
}

fn check_digest(actual: &str, expected_hex: &str) -> Result<String, UpdateFailure> {
    if !actual.eq_ignore_ascii_case(expected_hex) {
        return Err(UpdateFailure::Verification(format!(
            "SHA256 mismatch - the release publishes {}, the download hashes to {}",
            expected_hex.to_ascii_lowercase(),
            actual
        )));
    }
    Ok(actual.to_string())
}

/// SHA256 of a file, streamed so a whole binary never lands in memory at once.
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    sha256_reader(&mut file)
}

fn sha256_reader(reader: &mut impl Read) -> std::io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];

    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }

    let mut hex = String::with_capacity(64);
    for byte in hasher.finalize() {
        let _ = write!(hex, "{:02x}", byte);
    }
    Ok(hex)
}

fn authenticode_script(path_str: &str) -> String {
    // Single-quoted throughout: PowerShell interpolates nothing inside those,
    // and the one metacharacter left is handled by `ps_single_quoted`.
    // Strip CR/LF/NUL from Status and SignerCertificate.Subject so a crafted
    // X.509 Distinguished Name with an embedded newline cannot forge a second
    // `WINMEDIC_SIG:` line.
    format!(
        "$sig = Get-AuthenticodeSignature -LiteralPath {path}; \
         $st = if ($sig) {{ [string]$sig.Status -replace '[\\r\\n\\0]+', ' ' }} else {{ '' }}; \
         $sub = if ($sig -and $sig.SignerCertificate) {{ [string]$sig.SignerCertificate.Subject -replace '[\\r\\n\\0]+', ' ' }} else {{ '' }}; \
         Write-Output ('{marker}' + $st + '|' + $sub)",
        path = ps_single_quoted(path_str),
        marker = SIGNATURE_MARKER,
    )
}

/// Ask Windows what it thinks of the signature on `path`.
pub async fn authenticode_status(
    runner: &dyn CommandRunner,
    path: &Path,
    timeout: Duration,
) -> SignatureStatus {
    let Some(path_str) = path.to_str() else {
        return SignatureStatus::Unknown("the staged path is not valid UTF-8".to_string());
    };

    let script = authenticode_script(path_str);

    match runner.run_powershell(&script, timeout).await {
        Ok(output) => parse_signature_output(&output.stdout),
        Err(e) => SignatureStatus::Unknown(e),
    }
}

/// Where the verified download goes: `exe` itself, or `exe` renamed.
///
/// A file still named after its release, `winmedic-v0.4.1.exe`, takes the new
/// release's name. Kept, the name would state a version the file no longer
/// is, and Explorer, which caches icons by path, would keep showing the old
/// icon. Any other name was chosen by the user, or by WinGet, whose command
/// link points at it, so it stays; so does a name that is already taken.
pub fn install_target(exe: &Path, binary_name: &str) -> PathBuf {
    let Some(current) = exe.file_name().and_then(|n| n.to_str()) else {
        return exe.to_path_buf();
    };
    let target = exe.with_file_name(binary_name);
    if is_release_file_name(current)
        && is_release_file_name(binary_name)
        && is_safe_asset_name(binary_name)
        && !current.eq_ignore_ascii_case(binary_name)
        && !is_winget_install(exe)
        && !target.exists()
    {
        target
    } else {
        exe.to_path_buf()
    }
}

/// `winmedic-v<version>.exe`, the name the release workflow publishes under.
///
/// Strict about the characters, because [`SemVer::parse`] is lenient: it
/// reads the browser's duplicate `winmedic-v0.4.1 (1).exe` as a version too.
fn is_release_file_name(name: &str) -> bool {
    name.to_ascii_lowercase()
        .strip_prefix("winmedic-v")
        .and_then(|rest| rest.strip_suffix(".exe"))
        .is_some_and(|version| {
            version.starts_with(|c: char| c.is_ascii_digit())
                && version
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
                && SemVer::parse(version).is_some()
        })
}

/// Whether `exe` sits in WinGet's portable package directory
/// (`...\WinGet\Packages\<package>\`), which WinGet owns.
fn is_winget_install(exe: &Path) -> bool {
    let parts: Vec<String> = exe
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    parts
        .windows(2)
        .any(|pair| pair[0] == "winget" && pair[1] == "packages")
}

/// Move `staged` to `target`, parking the running image at `retired`.
///
/// `target` is normally `exe` itself; see [`install_target`]. The two renames
/// are the whole reason this works while WinMedic is running: Windows refuses
/// to delete or overwrite a mapped image but is happy to rename one. If the
/// second rename fails the first is undone, because "the update did not
/// install" must never also mean "and now there is no WinMedic here".
pub fn swap_in_place(
    exe: &Path,
    staged: &Path,
    retired: &Path,
    target: &Path,
) -> Result<(), UpdateFailure> {
    if is_reparse_point(staged) || is_reparse_point(retired) || is_reparse_point(target) {
        return Err(UpdateFailure::Verification(
            "refused to install through a link or junction".to_string(),
        ));
    }

    // A retired binary from an earlier update in this same session is still
    // mapped and cannot be removed; the rename below would then fail. Sweeping
    // it first costs nothing and covers the case where it *is* removable.
    let _ = fs::remove_file(retired);

    swap_in_place_with(exe, staged, retired, target, |from, to| {
        fs::rename(from, to)
    })
}

fn swap_in_place_with(
    exe: &Path,
    staged: &Path,
    retired: &Path,
    target: &Path,
    mut rename: impl FnMut(&Path, &Path) -> std::io::Result<()>,
) -> Result<(), UpdateFailure> {
    rename(exe, retired).map_err(|e| {
        UpdateFailure::Install(format!(
            "could not move the running binary aside to {}: {}",
            retired.display(),
            e
        ))
    })?;

    if let Err(e) = rename(staged, target) {
        let recovery = match rename(retired, exe) {
            Ok(()) => "the installed version was put back and is unchanged".to_string(),
            Err(restore_err) => format!(
                "and it could not be put back ({}); the previous binary is at {}",
                restore_err,
                retired.display()
            ),
        };
        return Err(UpdateFailure::Install(format!(
            "could not move the verified download into place: {} - {}",
            e, recovery
        )));
    }

    Ok(())
}

/// Park `exe` at `retired` and stream the verified bytes directly from the
/// locked `held` handle into a brand-new `target` file (`create_new` +
/// `FILE_FLAG_OPEN_REPARSE_POINT`). Works across volumes (e.g. admin-only
/// staging in `%ProgramData%` onto another drive) and never releases the
/// staging lock before writing.
fn install_from_held(
    exe: &Path,
    held: &mut fs::File,
    retired: &Path,
    target: &Path,
) -> Result<(), UpdateFailure> {
    if is_reparse_point(retired) || is_reparse_point(target) {
        return Err(UpdateFailure::Verification(
            "refused to install through a link or junction".to_string(),
        ));
    }
    held.seek(SeekFrom::Start(0)).map_err(|e| {
        UpdateFailure::Install(format!("could not rewind verified download: {}", e))
    })?;

    let _ = fs::remove_file(retired);
    fs::rename(exe, retired).map_err(|e| {
        UpdateFailure::Install(format!(
            "could not move the running binary aside to {}: {}",
            retired.display(),
            e
        ))
    })?;

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        opts.share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let rollback = |e: std::io::Error| -> UpdateFailure {
        let recovery = match fs::rename(retired, exe) {
            Ok(()) => "the installed version was put back and is unchanged".to_string(),
            Err(restore_err) => format!(
                "and it could not be put back ({}); the previous binary is at {}",
                restore_err,
                retired.display()
            ),
        };
        UpdateFailure::Install(format!(
            "could not write the verified download into place: {} - {}",
            e, recovery
        ))
    };

    // Never remove `target` when `create_new` itself fails (e.g. AlreadyExists):
    // this call did not create `target`, so deleting it would destroy a
    // pre-existing file.
    let mut dest = match opts.open(target) {
        Ok(file) => file,
        Err(e) => return Err(rollback(e)),
    };

    let write_result = std::io::copy(held, &mut dest).and_then(|_| dest.sync_all());
    drop(dest);

    if let Err(e) = write_result {
        let _ = fs::remove_file(target);
        return Err(rollback(e));
    }

    Ok(())
}

/// Delete the files a previous in-place update left beside `exe`.
///
/// A running image cannot delete itself, so the binary an update replaced
/// survives until the *next* start — this one. Staging files from an attempt
/// that died between the download and the swap are swept up too; on Windows an
/// attempt still in flight holds its staging file open, so a concurrent update
/// is protected by the OS rather than by a guess about timing.
///
/// Pins `exe`'s parent directory open without `FILE_SHARE_DELETE` (rejecting
/// symlinks/junctions on `dir` or any ancestor) and deletes each matching plain
/// file via its verified non-following handle (`remove_verified_file`), so an
/// unprivileged process in an unlocked folder such as `WinGet\Links` cannot
/// race a junction swap during elevated startup cleanup (#11).
///
/// Returns how many files were removed. Every failure is ignored: leftover junk
/// is untidy, not a reason to refuse to start.
pub fn clean_leftovers(exe: &Path) -> usize {
    let (Some(dir), Some(name)) = (exe.parent(), exe.file_name().and_then(|n| n.to_str())) else {
        return 0;
    };
    let Ok((_pinned_dir, canonical_dir)) = crate::utils::fs_stats::open_pinned_dir(dir, false)
    else {
        return 0;
    };
    leftover_names_in_pinned_dir(&canonical_dir, name, &[STAGING_INFIX, RETIRED_INFIX])
        .iter()
        .filter(|file_name| {
            crate::utils::fs_stats::remove_verified_file(&canonical_dir, file_name).is_ok()
        })
        .count()
}

/// Every file an update left beside `exe`, staged or replaced, for
/// [`crate::utils::self_remove`]: taking WinMedic off the PC takes them too.
pub fn update_leftovers(exe: &Path) -> Vec<PathBuf> {
    leftovers(exe, &[STAGING_INFIX, RETIRED_INFIX])
}

/// The plain (non-reparse) files beside `exe` that an update wrote under one
/// of `infixes`, verified inside a pinned non-following directory handle.
fn leftovers(exe: &Path, infixes: &[&str]) -> Vec<PathBuf> {
    let (Some(dir), Some(name)) = (exe.parent(), exe.file_name().and_then(|n| n.to_str())) else {
        return Vec::new();
    };
    let Ok((_pinned_dir, canonical_dir)) = crate::utils::fs_stats::open_pinned_dir(dir, false)
    else {
        return Vec::new();
    };
    leftover_names_in_pinned_dir(&canonical_dir, name, infixes)
        .into_iter()
        .map(|file_name| canonical_dir.join(file_name))
        .collect()
}

/// File names of plain (non-reparse) update leftovers inside an already-pinned
/// `canonical_dir`.
fn leftover_names_in_pinned_dir(
    canonical_dir: &Path,
    own_name: &str,
    infixes: &[&str],
) -> Vec<std::ffi::OsString> {
    let Ok(entries) = fs::read_dir(canonical_dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            if !crate::utils::fs_stats::is_plain_file(&path) {
                return None;
            }
            let file_name = entry.file_name();
            let candidate = file_name.to_str()?;
            is_update_leftover(candidate, own_name, infixes).then_some(file_name)
        })
        .collect()
}

/// `<name><infix><tag>` for the running executable's own name, or for a
/// release's name: an update that renamed the file left the replaced binary
/// under the name it had before. Matched case-insensitively to match Windows'
/// NTFS filename semantics.
fn is_update_leftover(candidate: &str, own_name: &str, infixes: &[&str]) -> bool {
    let candidate_lower = candidate.to_ascii_lowercase();
    let own_lower = own_name.to_ascii_lowercase();
    infixes.iter().any(|infix| {
        let infix_lower = infix.to_ascii_lowercase();
        candidate_lower.starts_with(&format!("{own_lower}{infix_lower}"))
            || candidate_lower
                .split_once(&infix_lower)
                .is_some_and(|(name, _)| is_release_file_name(name))
    })
}

/// How many more tries, how far apart, a restarted WinMedic gives the binary
/// its update replaced. Five seconds is far longer than closing a window takes.
const RETIRED_ATTEMPTS: u32 = 10;
const RETIRED_RETRY_INTERVAL: Duration = Duration::from_millis(500);

/// Canonicalize `raw_exe` (resolving WinGet links to their package directory)
/// and clean update leftovers beside it (and beside `raw_exe` if different).
fn clean_leftovers_resolved(raw_exe: &Path) -> (PathBuf, usize) {
    let resolved = canonicalize_install_exe(raw_exe);
    let mut removed = clean_leftovers(&resolved);
    if !resolved
        .to_string_lossy()
        .eq_ignore_ascii_case(&raw_exe.to_string_lossy())
    {
        removed += clean_leftovers(raw_exe);
    }
    (resolved, removed)
}

/// [`clean_leftovers`] for the running executable, plus more tries at a
/// replaced binary that is still in use.
///
/// An update restarts WinMedic while the process it replaced is still closing,
/// and until that process has exited it keeps the binary mapped. The retries
/// run on a thread of their own, so the start does not wait for them. Staging
/// files are not retried: one still in use belongs to an update in flight.
///
/// Best-effort by design and safe to call before anything else in `main`: it
/// only ever removes files whose name starts with the running executable's own
/// file name, or a release's `winmedic-v<version>.exe`, plus an update infix
/// this module writes.
pub fn sweep_leftovers_beside_current_exe() {
    let Ok(raw_exe) = std::env::current_exe() else {
        return;
    };
    let (exe, _) = clean_leftovers_resolved(&raw_exe);
    if leftovers(&exe, &[RETIRED_INFIX]).is_empty() {
        return;
    }
    std::thread::spawn(move || delete_retired(&exe, RETIRED_ATTEMPTS, RETIRED_RETRY_INTERVAL));
}

/// Try up to `attempts` times, `interval` apart, to delete the replaced
/// binaries beside `exe`. Returns whether none is left.
///
/// Keeps `exe`'s parent directory pinned open without `FILE_SHARE_DELETE`
/// across the entire retry loop and deletes via `remove_verified_file` so an
/// unlocked user folder (such as `WinGet\Links` or `Downloads`) cannot be
/// swapped for a junction between retry attempts (#11).
fn delete_retired(exe: &Path, attempts: u32, interval: Duration) -> bool {
    let (Some(dir), Some(name)) = (exe.parent(), exe.file_name().and_then(|n| n.to_str())) else {
        return true;
    };
    let Ok((_pinned_dir, canonical_dir)) = crate::utils::fs_stats::open_pinned_dir(dir, false)
    else {
        return false;
    };
    for _ in 0..attempts {
        std::thread::sleep(interval);
        let remaining = leftover_names_in_pinned_dir(&canonical_dir, name, &[RETIRED_INFIX]);
        if remaining.iter().all(|file_name| {
            crate::utils::fs_stats::remove_verified_file(&canonical_dir, file_name).is_ok()
        }) {
            return true;
        }
    }
    false
}

/// Why an elevated WinMedic must not auto-relaunch `exe` without a UAC prompt,
/// if anything: `exe` sits in a location a non-administrator can modify or
/// redirect, so relaunching it with an inherited Administrator token would
/// allow medium-to-high privilege escalation.
fn relaunch_location_problem(exe: &Path) -> Option<String> {
    acl::admin_only_problem(exe)
}

/// Start the binary an update installed, as the desktop window.
///
/// No arguments: the user asked for the update from the window, so the window
/// is what comes back. When running elevated, WinMedic only auto-relaunches if
/// the target sits in an admin-only location (e.g. Program Files); otherwise
/// the user is told to start the updated binary themselves rather than
/// silently inheriting the Administrator token from a user-writable folder.
///
/// `CREATE_NO_WINDOW` because this process has already given its console back
/// (see [`crate::utils::console`]): a plain spawn would open a console window
/// for the new process that flashes up before it gives that one back too. No
/// stdio for the same reason: there is none to pass on.
pub fn start_installed(exe: &Path) -> Result<(), String> {
    use std::process::Stdio;

    if admin::is_admin()
        && let Some(problem) = relaunch_location_problem(exe)
    {
        return Err(format!(
            "refusing to auto-relaunch elevated from a non-admin location: {problem}"
        ));
    }

    let mut cmd = std::process::Command::new(exe);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("could not start {}: {e}", exe.display()))
}

/// The app's seam onto replacing its own executable.
///
/// Same shape and same reason as
/// [`crate::safety::restore_point::RestorePointService`]: [`Self::inert`] is the
/// default, so an [`crate::app::App`] built in a test cannot download or install
/// anything, and only the desktop front end installs the real one.
pub type InstallFuture =
    Pin<Box<dyn Future<Output = Result<InstalledUpdate, UpdateFailure>> + Send>>;

#[derive(Debug, Clone, Copy)]
pub struct SelfUpdateService {
    install: fn(InstallPlan, Option<UnboundedSender<InstallProgress>>) -> InstallFuture,
    /// Whether `install` really downloads and replaces a file. Carried as data
    /// so a guard test can assert an app is inert *without* invoking it.
    live: bool,
}

impl SelfUpdateService {
    /// The real thing: downloads from GitHub and replaces the binary on disk.
    pub fn real() -> Self {
        fn install(
            plan: InstallPlan,
            progress: Option<UnboundedSender<InstallProgress>>,
        ) -> InstallFuture {
            Box::pin(async move {
                let runner = SystemCommandRunner::new();
                let installed =
                    super::self_update::install(Fetcher::curl(), &runner, &plan, progress.as_ref())
                        .await?;
                show_in_the_shell(&runner, &installed).await;
                Ok(installed)
            })
        }
        Self {
            install,
            live: true,
        }
    }

    /// Reports [`UpdateFailure::NotRequested`] without touching the network or
    /// the disk. The default.
    pub fn inert() -> Self {
        fn install(_: InstallPlan, _: Option<UnboundedSender<InstallProgress>>) -> InstallFuture {
            Box::pin(std::future::ready(Err(UpdateFailure::NotRequested)))
        }
        Self {
            install,
            live: false,
        }
    }

    /// Whether [`Self::install`] reaches the network and the filesystem.
    pub fn is_live(&self) -> bool {
        self.live
    }

    pub fn install(
        &self,
        plan: InstallPlan,
        progress: Option<UnboundedSender<InstallProgress>>,
    ) -> InstallFuture {
        (self.install)(plan, progress)
    }
}

impl Default for SelfUpdateService {
    fn default() -> Self {
        Self::inert()
    }
}

/// Make Windows show the update: shortcuts follow a renamed binary, and
/// Explorer draws the new binary's own icon.
///
/// Best effort, after the fact: the update is installed whatever happens here.
async fn show_in_the_shell(runner: &dyn CommandRunner, installed: &InstalledUpdate) {
    let mut changed = vec![installed.installed.clone()];
    if installed.installed != installed.replaced {
        changed.extend(retarget_shortcuts(runner, &installed.replaced, &installed.installed).await);
    }
    for path in &changed {
        notify_shell(path);
    }
    if installed.installed == installed.replaced {
        // Same path, so Explorer's icon cache still holds the old binary's
        // icon under it. This is the notice installers send after changing
        // icons: it rebuilds the cached ones.
        notify_shell_icons_changed();
    }
}

/// Point the shortcuts that start `old` at `new`, and return the ones changed.
///
/// A renamed binary would otherwise break every desktop, Start menu and
/// taskbar shortcut to it. Only shortcuts whose target is exactly `old` are
/// touched; one in a folder this account cannot write (all users' shortcuts,
/// unelevated) keeps its old target.
pub async fn retarget_shortcuts(
    runner: &dyn CommandRunner,
    old: &Path,
    new: &Path,
) -> Vec<PathBuf> {
    let script = format!(
        "$old = {}; $new = {}; $shell = New-Object -ComObject WScript.Shell; \
         $dirs = @('Desktop', 'CommonDesktopDirectory', 'Programs', 'CommonPrograms' | ForEach-Object {{ [Environment]::GetFolderPath($_) }}) + (Join-Path $env:APPDATA 'Microsoft\\Internet Explorer\\Quick Launch\\User Pinned') | Where-Object {{ $_ -and (Test-Path -LiteralPath $_) }}; \
         foreach ($lnk in Get-ChildItem -LiteralPath $dirs -Filter *.lnk -Recurse -File -ErrorAction SilentlyContinue) {{ \
         try {{ $s = $shell.CreateShortcut($lnk.FullName); \
         if ($s.TargetPath -ieq $old) {{ \
         $s.TargetPath = $new; \
         if ($s.IconLocation.StartsWith($old + ',', [StringComparison]::OrdinalIgnoreCase)) {{ $s.IconLocation = $new + $s.IconLocation.Substring($old.Length) }}; \
         $s.Save(); $lnk.FullName }} }} catch {{ }} }}",
        ps_single_quoted(&old.to_string_lossy()),
        ps_single_quoted(&new.to_string_lossy()),
    );
    let Ok(out) = runner
        .run_powershell(&script, Duration::from_secs(30))
        .await
    else {
        return Vec::new();
    };
    out.stdout
        .lines()
        .map(str::trim)
        .filter(|line| line.to_ascii_lowercase().ends_with(".lnk"))
        .map(PathBuf::from)
        .collect()
}

/// Tell Explorer that `path` changed, so it redraws the item.
fn notify_shell(path: &Path) {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::{
            SHCNE_UPDATEITEM, SHCNF_FLUSHNOWAIT, SHCNF_PATHW, SHChangeNotify,
        };

        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: `wide` is a NUL-terminated UTF-16 path that outlives the
        // call, which is what SHCNF_PATHW asks for; the second item is unused.
        unsafe {
            SHChangeNotify(
                SHCNE_UPDATEITEM as i32,
                SHCNF_PATHW | SHCNF_FLUSHNOWAIT,
                wide.as_ptr().cast(),
                std::ptr::null(),
            );
        }
    }
    #[cfg(not(windows))]
    let _ = path;
}

/// Tell Explorer that icons changed, so it rebuilds the ones it cached.
fn notify_shell_icons_changed() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Shell::{SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SHChangeNotify};

        // SAFETY: SHCNE_ASSOCCHANGED takes no items; both must be null.
        unsafe {
            SHChangeNotify(
                SHCNE_ASSOCCHANGED as i32,
                SHCNF_IDLIST,
                std::ptr::null(),
                std::ptr::null(),
            );
        }
    }
}

// ------------------------------------------------------------------ helpers

fn step(progress: Option<&UnboundedSender<InstallProgress>>, message: impl Into<String>) {
    report(progress, InstallProgress::Step(message.into()));
}

fn report(progress: Option<&UnboundedSender<InstallProgress>>, what: InstallProgress) {
    if let Some(tx) = progress {
        let _ = tx.send(what);
    }
}

/// `<exe file name><infix><tag>`, in the executable's own directory.
fn sibling(exe: &Path, infix: &str, tag: &str) -> Result<PathBuf, UpdateFailure> {
    let name = exe
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            UpdateFailure::Environment(format!(
                "the executable path has no usable file name: {}",
                exe.display()
            ))
        })?
        .to_string();
    Ok(exe.with_file_name(format!("{}{}{}", name, infix, tag_slug(tag))))
}

/// Append `suffix` to a path's file name without going through lossy `Display`.
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.to_path_buf().into_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// A release tag comes off the network and ends up inside a file name, so
/// anything that is not plainly a tag character becomes `_`.
fn tag_slug(tag: &str) -> String {
    let slug: String = tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(40)
        .collect();

    if slug.is_empty() {
        "update".to_string()
    } else {
        slug
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    /// Minimal scoped temp directory; the crate has no dev-dependency on
    /// `tempfile`. Mirrors the helper in `config`.
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let unique = format!(
                "winmedic_selfupdate_{}_{}_{:?}",
                label,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("failed to create temp dir");
            Self { path }
        }

        fn file(&self, name: &str, contents: &str) -> PathBuf {
            let path = self.path.join(name);
            fs::write(&path, contents).expect("failed to write temp file");
            path
        }

        fn names(&self) -> Vec<String> {
            let mut found: Vec<String> = fs::read_dir(&self.path)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().into_string().ok())
                .collect();
            found.sort();
            found
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    /// Bytes the stub fetcher hands back, keyed by URL.
    ///
    /// A `Fetcher` is a plain function pointer — that is what keeps
    /// [`SelfUpdateService`] `Copy` — so a stub cannot capture per-test data.
    /// Keying on the URL gives each test its own entries and keeps the suite
    /// safe to run in parallel.
    fn stub_bodies() -> &'static Mutex<HashMap<String, Vec<u8>>> {
        static BODIES: OnceLock<Mutex<HashMap<String, Vec<u8>>>> = OnceLock::new();
        BODIES.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn serve(url: &str, body: &[u8]) {
        stub_bodies()
            .lock()
            .unwrap()
            .insert(url.to_string(), body.to_vec());
    }

    fn stub_fetcher() -> Fetcher {
        fn fetch(request: FetchRequest) -> FetchFuture {
            Box::pin(async move {
                let body = stub_bodies().lock().unwrap().get(&request.url).cloned();
                match body {
                    Some(bytes) => fs::write(&request.dest, bytes).map_err(|e| {
                        UpdateFailure::Download(format!("stub could not write: {}", e))
                    }),
                    None => Err(UpdateFailure::Download(format!(
                        "stub has nothing for {}",
                        request.url
                    ))),
                }
            })
        }
        Fetcher::from_fn(fetch)
    }

    const DOWNLOAD_BASE: &str = "https://github.com/SecretLUL/WinMedic/releases/download/v9.9.9";

    /// A plan whose two URLs are unique to `label`, so parallel tests never
    /// share stub entries.
    fn plan_for(dir: &TempDir, label: &str) -> InstallPlan {
        let binary_url = format!("{}/winmedic-{}.exe", DOWNLOAD_BASE, label);
        InstallPlan {
            download: UpdateDownload {
                binary_name: format!("winmedic-{}.exe", label),
                checksum_url: format!("{}.sha256", binary_url),
                binary_url,
                size: 0,
            },
            exe: dir.path.join("winmedic.exe"),
            tag: "v9.9.9".to_string(),
            timeout: Duration::from_secs(5),
        }
    }

    // ------------------------------------------------------------- hashing

    /// The two shortest NIST vectors, so a wrong hash function cannot pass.
    #[test]
    fn sha256_matches_the_published_vectors() {
        let dir = TempDir::new("vectors");

        let empty = dir.file("empty", "");
        assert_eq!(
            sha256_file(&empty).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let abc = dir.file("abc", "abc");
        assert_eq!(
            sha256_file(&abc).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// Longer than the read buffer, so the streaming loop is actually exercised
    /// rather than a single-chunk special case.
    #[test]
    fn sha256_hashes_a_file_larger_than_the_read_buffer() {
        let dir = TempDir::new("large");
        let big = dir.file("big", &"a".repeat(200_000));

        let digest = sha256_file(&big).unwrap();
        assert_eq!(digest.len(), 64);
        assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
        // Same bytes, same digest — the loop must not depend on chunk edges.
        let again = dir.file("big2", &"a".repeat(200_000));
        assert_eq!(digest, sha256_file(&again).unwrap());
    }

    #[test]
    fn verify_staged_accepts_the_matching_digest_in_either_case() {
        let dir = TempDir::new("verify_ok");
        let file = dir.file("payload", "abc");
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

        assert_eq!(verify_staged(&file, expected).unwrap(), expected);
        assert_eq!(
            verify_staged(&file, &expected.to_ascii_uppercase()).unwrap(),
            expected
        );
    }

    #[test]
    fn verify_staged_reports_both_digests_on_a_mismatch() {
        let dir = TempDir::new("verify_bad");
        let file = dir.file("payload", "abc");

        let err = verify_staged(&file, &"0".repeat(64)).unwrap_err();
        assert!(err.is_verification_failure());
        assert!(err.reason().contains("ba7816bf"), "{}", err.reason());
        assert!(err.reason().contains(&"0".repeat(64)));
    }

    // ------------------------------------------------------------ manifest

    #[test]
    fn a_manifest_naming_another_file_is_rejected() {
        let dir = TempDir::new("manifest_other");
        let hash = "a".repeat(64);
        let manifest = dir.file("m.sha256", &format!("{}  winmedic-v0.0.1.exe\n", hash));

        let err = read_checksum_manifest(&manifest, "winmedic-v0.3.3.exe").unwrap_err();
        assert!(err.is_verification_failure());
        assert!(err.reason().contains("winmedic-v0.0.1.exe"));
    }

    #[test]
    fn a_manifest_for_the_expected_file_yields_its_digest() {
        let dir = TempDir::new("manifest_ok");
        let hash = "A".repeat(64);
        let manifest = dir.file("m.sha256", &format!("{}  winmedic-v0.3.3.exe\n", hash));

        assert_eq!(
            read_checksum_manifest(&manifest, "winmedic-v0.3.3.exe").unwrap(),
            "a".repeat(64)
        );
    }

    #[test]
    fn an_oversized_manifest_is_refused_before_it_is_parsed() {
        let dir = TempDir::new("manifest_big");
        let manifest = dir.file("m.sha256", &"x".repeat(MAX_CHECKSUM_BYTES as usize + 1));

        let err = read_checksum_manifest(&manifest, "winmedic.exe").unwrap_err();
        assert!(err.is_verification_failure());
    }

    // ---------------------------------------------------------------- swap

    #[test]
    fn the_swap_installs_the_new_binary_and_parks_the_old_one() {
        let dir = TempDir::new("swap_ok");
        let exe = dir.file("winmedic.exe", "old");
        let staged = dir.file("winmedic.exe.new-v1", "new");
        let retired = dir.path.join("winmedic.exe.old-v1");

        swap_in_place(&exe, &staged, &retired, &exe).unwrap();

        assert_eq!(fs::read_to_string(&exe).unwrap(), "new");
        assert_eq!(fs::read_to_string(&retired).unwrap(), "old");
        assert!(!staged.exists());
    }

    /// The half-applied state is the dangerous one: the old binary has already
    /// moved aside when the second rename fails, so there would be no WinMedic
    /// at the path the user launches.
    #[test]
    fn a_failed_second_rename_puts_the_old_binary_back() {
        let dir = TempDir::new("swap_rollback");
        let exe = dir.file("winmedic.exe", "old");
        let staged = dir.path.join("winmedic.exe.new-v1"); // never created
        let retired = dir.path.join("winmedic.exe.old-v1");

        let err = swap_in_place(&exe, &staged, &retired, &exe).unwrap_err();

        assert_eq!(err.kind(), "INSTALL");
        assert!(err.reason().contains("put back"), "{}", err.reason());
        assert_eq!(fs::read_to_string(&exe).unwrap(), "old");
        assert!(!retired.exists());
    }

    // ------------------------------------------------------------- cleanup

    #[test]
    fn cleanup_removes_only_this_executables_update_leftovers() {
        let dir = TempDir::new("cleanup");
        let exe = dir.file("winmedic.exe", "current");
        dir.file("winmedic.exe.old-v0.3.1", "retired");
        dir.file("winmedic.exe.new-v0.3.2", "staged");
        dir.file("winmedic.exe.new-v0.3.2.sha256", "manifest");
        // Neither belongs to this executable's update machinery.
        dir.file("winmedic.exe.config", "keep");
        dir.file("other.exe.old-v1", "keep");
        // An older release the user kept is a program, not a leftover.
        dir.file("winmedic-v0.3.0.exe", "keep");

        assert_eq!(clean_leftovers(&exe), 3);
        assert_eq!(
            dir.names(),
            vec![
                "other.exe.old-v1",
                "winmedic-v0.3.0.exe",
                "winmedic.exe",
                "winmedic.exe.config"
            ]
        );
    }

    /// The startup sweep in `main` resolves the running executable itself, and
    /// this is the only test that can check that half — the running executable
    /// here is the test binary, so the file it plants is named after that.
    #[test]
    fn the_startup_sweep_finds_the_running_executables_own_leftovers() {
        let exe = std::env::current_exe().expect("a test binary has a path");
        let mut planted = exe.clone().into_os_string();
        planted.push(".old-v0.0.0-probe");
        let planted = PathBuf::from(planted);
        fs::write(&planted, "a retired build").expect("failed to plant a leftover");

        sweep_leftovers_beside_current_exe();
        assert!(!planted.exists(), "the startup sweep missed {:?}", planted);
    }

    /// The process an update replaced is still closing when the new one
    /// starts, and holds the retired binary until it has exited. The retry
    /// waits that out, and never touches a staging file.
    #[cfg(windows)]
    #[test]
    fn a_retired_binary_still_in_use_is_deleted_once_it_is_released() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x1;

        let dir = TempDir::new("retired_in_use");
        let exe = dir.file("winmedic.exe", "current");
        let retired = dir.file("winmedic.exe.old-v0.3.1", "retired");
        let staged = dir.file("winmedic.exe.new-v0.3.2", "staged");

        // No FILE_SHARE_DELETE: refuses deletion the way a mapped image does.
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&retired)
            .unwrap();
        assert!(!delete_retired(&exe, 2, Duration::from_millis(10)));
        assert!(retired.exists());

        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            drop(held);
        });
        assert!(delete_retired(&exe, 40, Duration::from_millis(50)));
        release.join().unwrap();

        assert!(!retired.exists());
        assert!(staged.exists(), "the retry deleted a staging file");
    }

    #[test]
    fn cleanup_on_a_directory_without_leftovers_removes_nothing() {
        let dir = TempDir::new("cleanup_empty");
        let exe = dir.file("winmedic.exe", "current");

        assert_eq!(clean_leftovers(&exe), 0);
        assert_eq!(dir.names(), vec!["winmedic.exe"]);
    }

    // ------------------------------------------------------- curl arguments

    #[tokio::test]
    async fn the_download_pins_https_across_redirects_and_caps_the_size() {
        let dir = TempDir::new("curl_args");
        let mock = MockCommandRunner::new();
        mock.add_response("curl.exe", CmdOutput::ok(""));

        let dest = dir.path.join("winmedic.exe.new-v1");
        curl_download(
            &mock,
            &FetchRequest {
                url: format!("{}/winmedic-v9.9.9.exe", DOWNLOAD_BASE),
                dest: dest.clone(),
                max_bytes: 1234,
                timeout: Duration::from_secs(30),
            },
        )
        .await
        .unwrap();

        let executed = mock.executed();
        assert_eq!(executed.len(), 1);
        let cmd = &executed[0];
        // First, or curl has read the user's .curlrc by then.
        assert!(cmd.starts_with("curl.exe -q "), "{}", cmd);
        assert!(cmd.contains(" -g "), "{}", cmd);
        assert!(cmd.contains("-sSf"), "{}", cmd);
        assert!(cmd.contains("--proto =https"), "{}", cmd);
        // Without this a redirect could drop the transfer onto plain HTTP.
        assert!(cmd.contains("--proto-redir =https"), "{}", cmd);
        assert!(cmd.contains("--max-filesize 1234"), "{}", cmd);
        assert!(cmd.contains("--max-time 30"), "{}", cmd);
        assert!(cmd.contains(dest.to_str().unwrap()), "{}", cmd);
        assert!(
            cmd.contains(&format!(" -- {}/winmedic-v9.9.9.exe", DOWNLOAD_BASE)),
            "{}",
            cmd
        );
    }

    #[tokio::test]
    async fn the_download_refuses_a_url_outside_the_release_download_path() {
        let dir = TempDir::new("curl_offsite");
        let mock = MockCommandRunner::new();
        mock.add_response("curl.exe", CmdOutput::ok(""));

        for url in [
            // Right host, wrong path: a repository page is not a release asset.
            "https://github.com/SecretLUL/WinMedic/raw/main/evil.exe",
            // Another account's release assets are still not this project's.
            "https://github.com/attacker/WinMedic/releases/download/v1/winmedic.exe",
            "https://evil.example/winmedic.exe",
            // Dot segments climb out of the download path; curl would remove them.
            "https://github.com/SecretLUL/WinMedic/releases/download/v1/../../../../attacker/WinMedic/releases/download/v1/winmedic.exe",
            // A backslash is a path separator to some clients, so it climbs the same way.
            r"https://github.com/SecretLUL/WinMedic/releases/download/v1\..\..\winmedic.exe",
        ] {
            let err = curl_download(
                &mock,
                &FetchRequest {
                    url: url.to_string(),
                    dest: dir.path.join("out"),
                    max_bytes: 1024,
                    timeout: Duration::from_secs(5),
                },
            )
            .await
            .unwrap_err();

            assert!(err.is_verification_failure(), "{} was accepted", url);
        }
        assert!(
            mock.executed().is_empty(),
            "curl ran for a rejected URL: {:?}",
            mock.executed()
        );
    }

    #[tokio::test]
    async fn a_failing_curl_leaves_no_partial_file_behind() {
        let dir = TempDir::new("curl_fail");
        let mock = MockCommandRunner::new();
        mock.add_response("curl.exe", CmdOutput::failed(22, "curl: (22) HTTP 404"));

        let dest = dir.path.join("winmedic.exe.new-v1");
        fs::write(&dest, "half a download").unwrap();

        let err = curl_download(
            &mock,
            &FetchRequest {
                url: format!("{}/winmedic-v9.9.9.exe", DOWNLOAD_BASE),
                dest: dest.clone(),
                max_bytes: 1024,
                timeout: Duration::from_secs(5),
            },
        )
        .await
        .unwrap_err();

        assert_eq!(err.kind(), "DOWNLOAD");
        assert!(err.reason().contains("404"), "{}", err.reason());
        assert!(!dest.exists());
    }

    // ----------------------------------------------------------- signatures

    #[test]
    fn signature_statuses_map_onto_what_windows_reports() {
        assert_eq!(
            parse_signature_output("WINMEDIC_SIG:Valid|CN=Example, O=Example"),
            SignatureStatus::Valid("CN=Example, O=Example".to_string())
        );
        assert_eq!(
            parse_signature_output("WINMEDIC_SIG:NotSigned|"),
            SignatureStatus::Unsigned
        );
        assert_eq!(
            parse_signature_output("WINMEDIC_SIG:HashMismatch|CN=Example"),
            SignatureStatus::Invalid("HashMismatch".to_string())
        );
        assert_eq!(
            parse_signature_output("WINMEDIC_SIG:NotTrusted|CN=Self"),
            SignatureStatus::Invalid("NotTrusted".to_string())
        );
        assert!(matches!(
            parse_signature_output("WINMEDIC_SIG:UnknownError|"),
            SignatureStatus::Unknown(_)
        ));
        // With a signer it is a signature Windows did not accept: an
        // untrusted root, an expired or a revoked certificate.
        assert_eq!(
            parse_signature_output("WINMEDIC_SIG:UnknownError|CN=Self"),
            SignatureStatus::Invalid("UnknownError, signed by CN=Self".to_string())
        );
        // A localized error instead of the marker must not read as "signed".
        assert!(matches!(
            parse_signature_output("Der Befehl wurde nicht gefunden."),
            SignatureStatus::Unknown(_)
        ));
    }

    // ------------------------------------------------------- orchestration

    #[tokio::test]
    async fn a_verified_download_replaces_the_binary_and_leaves_no_staging_files() {
        let dir = TempDir::new("install_ok");
        fs::write(dir.path.join("winmedic.exe"), "the old build").unwrap();
        let plan = plan_for(&dir, "ok");

        let payload = b"the new build";
        serve(&plan.download.binary_url, payload);
        // The digest has to be the real one, so it is computed the same way the
        // release workflow computes it rather than hard-coded.
        let probe = dir.file("probe", "");
        fs::write(&probe, payload).unwrap();
        let real_digest = sha256_file(&probe).unwrap();
        fs::remove_file(&probe).unwrap();
        serve(
            &plan.download.checksum_url,
            format!("{}  {}\n", real_digest, plan.download.binary_name).as_bytes(),
        );

        let mock = MockCommandRunner::new();
        mock.add_response("powershell", CmdOutput::ok("WINMEDIC_SIG:NotSigned|"));

        let installed = install(stub_fetcher(), &mock, &plan, None).await.unwrap();

        assert_eq!(installed.sha256, real_digest);
        assert_eq!(installed.signature, SignatureStatus::Unsigned);
        assert_eq!(
            fs::read_to_string(dir.path.join("winmedic.exe")).unwrap(),
            "the new build"
        );
        assert_eq!(
            fs::read_to_string(&installed.retired).unwrap(),
            "the old build"
        );
        // The manifest is gone and nothing is staged.
        assert_eq!(dir.names(), vec!["winmedic.exe", "winmedic.exe.old-v9.9.9"]);
    }

    /// The case the user met: `winmedic-v0.4.1.exe` running v0.5.0 afterwards.
    #[tokio::test]
    async fn a_file_named_after_its_release_takes_the_new_releases_name() {
        let dir = TempDir::new("install_renamed");
        let mut plan = plan_for(&dir, "v9.9.9");
        plan.exe = dir.file("winmedic-v0.1.0.exe", "the old build");

        let payload = b"the new build";
        serve(&plan.download.binary_url, payload);
        let probe = dir.file("probe", "");
        fs::write(&probe, payload).unwrap();
        let digest = sha256_file(&probe).unwrap();
        fs::remove_file(&probe).unwrap();
        serve(
            &plan.download.checksum_url,
            format!("{}  {}\n", digest, plan.download.binary_name).as_bytes(),
        );
        let mock = MockCommandRunner::new();
        mock.add_response("powershell", CmdOutput::ok("WINMEDIC_SIG:NotSigned|"));

        let installed = install(stub_fetcher(), &mock, &plan, None).await.unwrap();

        assert_eq!(installed.installed, dir.path.join("winmedic-v9.9.9.exe"));
        assert_eq!(installed.replaced, plan.exe);
        assert_eq!(
            fs::read_to_string(&installed.installed).unwrap(),
            "the new build"
        );
        assert_eq!(
            dir.names(),
            vec!["winmedic-v0.1.0.exe.old-v9.9.9", "winmedic-v9.9.9.exe"]
        );

        // The next start, from the new name, sweeps the old one away.
        assert_eq!(clean_leftovers(&installed.installed), 1);
        assert_eq!(dir.names(), vec!["winmedic-v9.9.9.exe"]);
    }

    #[test]
    fn only_a_release_name_outside_winget_is_renamed() {
        let dir = TempDir::new("install_target");
        let release = dir.file("winmedic-v0.4.1.exe", "");
        assert_eq!(
            install_target(&release, "winmedic-v0.5.0.exe"),
            dir.path.join("winmedic-v0.5.0.exe")
        );
        assert_eq!(
            install_target(&dir.path.join("WinMedic-V0.4.1.EXE"), "winmedic-v0.5.0.exe"),
            dir.path.join("winmedic-v0.5.0.exe"),
            "Windows names are case-insensitive"
        );

        // A name the user chose, or WinGet's, stays.
        for kept in [
            "winmedic.exe",
            "WinMedic Tool.exe",
            "winmedic-v0.4.1 (1).exe",
        ] {
            let exe = dir.path.join(kept);
            assert_eq!(install_target(&exe, "winmedic-v0.5.0.exe"), exe, "{kept}");
        }
        let winget = PathBuf::from(
            r"C:\Users\u\AppData\Local\Microsoft\WinGet\Packages\SecretLUL.WinMedic_Microsoft.Winget.Source_8wekyb3d8bbwe\winmedic-v0.4.1.exe",
        );
        assert_eq!(install_target(&winget, "winmedic-v0.5.0.exe"), winget);

        // A download that is not a release name, and a name that is taken.
        assert_eq!(install_target(&release, "winmedic.exe"), release);
        dir.file("winmedic-v0.6.0.exe", "a copy the user keeps");
        assert_eq!(install_target(&release, "winmedic-v0.6.0.exe"), release);
    }

    #[tokio::test]
    async fn shortcuts_are_retargeted_by_exact_path_and_reported() {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "WScript.Shell",
            CmdOutput::ok(
                "C:\\Users\\u\\Desktop\\WinMedic.lnk\r\nC:\\Users\\u\\AppData\\Roaming\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned\\TaskBar\\WinMedic.lnk\r\n",
            ),
        );

        let changed = retarget_shortcuts(
            &mock,
            Path::new(r"C:\Tools\winmedic-v0.4.1.exe"),
            Path::new(r"C:\Tools\winmedic-v0.5.0.exe"),
        )
        .await;

        assert_eq!(changed.len(), 2);
        let script = mock.executed().join("\n");
        assert!(
            script.contains(r"$old = 'C:\Tools\winmedic-v0.4.1.exe'"),
            "{script}"
        );
        assert!(
            script.contains(r"$new = 'C:\Tools\winmedic-v0.5.0.exe'"),
            "{script}"
        );
        assert!(script.contains("-ieq $old"), "only exact targets: {script}");
    }

    /// The case the whole module exists for: bytes that are not what the release
    /// says they are must not reach the path the user launches.
    #[tokio::test]
    async fn a_tampered_download_is_never_installed() {
        let dir = TempDir::new("install_tampered");
        fs::write(dir.path.join("winmedic.exe"), "the old build").unwrap();
        let plan = plan_for(&dir, "tampered");

        serve(&plan.download.binary_url, b"a payload nobody published");
        serve(
            &plan.download.checksum_url,
            format!("{}  {}\n", "b".repeat(64), plan.download.binary_name).as_bytes(),
        );

        let mock = MockCommandRunner::new();
        mock.add_response("powershell", CmdOutput::ok("WINMEDIC_SIG:NotSigned|"));

        let err = install(stub_fetcher(), &mock, &plan, None)
            .await
            .unwrap_err();

        assert!(err.is_verification_failure(), "{:?}", err);
        assert_eq!(
            fs::read_to_string(dir.path.join("winmedic.exe")).unwrap(),
            "the old build"
        );
        // The rejected bytes are not left sitting next to the real binary.
        assert_eq!(dir.names(), vec!["winmedic.exe"]);
        // The signature was never consulted: verification failed first.
        assert!(mock.executed().is_empty());
    }

    /// A signature Windows rejects outranks a checksum that matches — the
    /// checksum only proves the file matches the manifest next to it.
    #[tokio::test]
    async fn a_rejected_authenticode_signature_blocks_an_otherwise_valid_download() {
        let dir = TempDir::new("install_badsig");
        fs::write(dir.path.join("winmedic.exe"), "the old build").unwrap();
        let plan = plan_for(&dir, "badsig");

        let payload = b"signed but broken";
        serve(&plan.download.binary_url, payload);
        let probe = dir.file("probe", "");
        fs::write(&probe, payload).unwrap();
        let real_digest = sha256_file(&probe).unwrap();
        fs::remove_file(&probe).unwrap();
        serve(
            &plan.download.checksum_url,
            format!("{}  {}\n", real_digest, plan.download.binary_name).as_bytes(),
        );

        let mock = MockCommandRunner::new();
        mock.add_response(
            "powershell",
            CmdOutput::ok("WINMEDIC_SIG:HashMismatch|CN=X"),
        );

        let err = install(stub_fetcher(), &mock, &plan, None)
            .await
            .unwrap_err();

        assert!(err.is_verification_failure());
        assert!(err.reason().contains("HashMismatch"), "{}", err.reason());
        assert_eq!(
            fs::read_to_string(dir.path.join("winmedic.exe")).unwrap(),
            "the old build"
        );
        assert_eq!(dir.names(), vec!["winmedic.exe"]);
    }

    #[tokio::test]
    async fn a_download_that_writes_nothing_is_reported_as_a_download_failure() {
        let dir = TempDir::new("install_nofile");
        fs::write(dir.path.join("winmedic.exe"), "the old build").unwrap();
        let plan = plan_for(&dir, "nofile");
        // Nothing served: the stub fetcher errors instead of writing.

        let mock = MockCommandRunner::new();
        let err = install(stub_fetcher(), &mock, &plan, None)
            .await
            .unwrap_err();

        assert_eq!(err.kind(), "DOWNLOAD");
        assert_eq!(
            fs::read_to_string(dir.path.join("winmedic.exe")).unwrap(),
            "the old build"
        );
    }

    #[tokio::test]
    async fn the_progress_channel_narrates_every_step_in_order() {
        let dir = TempDir::new("install_progress");
        fs::write(dir.path.join("winmedic.exe"), "old").unwrap();
        let plan = plan_for(&dir, "progress");

        let payload = b"new";
        serve(&plan.download.binary_url, payload);
        let probe = dir.file("probe", "");
        fs::write(&probe, payload).unwrap();
        let digest = sha256_file(&probe).unwrap();
        fs::remove_file(&probe).unwrap();
        serve(
            &plan.download.checksum_url,
            format!("{}  {}\n", digest, plan.download.binary_name).as_bytes(),
        );

        let mock = MockCommandRunner::new();
        mock.add_response("powershell", CmdOutput::ok("WINMEDIC_SIG:NotSigned|"));

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        install(stub_fetcher(), &mock, &plan, Some(&tx))
            .await
            .unwrap();
        drop(tx);

        let mut steps = Vec::new();
        let mut downloaded = Vec::new();
        while let Ok(progress) = rx.try_recv() {
            match progress {
                InstallProgress::Step(step) => steps.push(step),
                InstallProgress::Downloaded { received, total } => {
                    downloaded.push((received, total))
                }
            }
        }
        // However fast the download was, it ends with all of it.
        let size = payload.len() as u64;
        assert_eq!(downloaded.last(), Some(&(size, size)), "{downloaded:?}");
        assert_eq!(steps.len(), 5, "{:?}", steps);
        assert!(steps[0].starts_with("Downloading winmedic-progress.exe"));
        assert!(steps[2].contains("SHA256"));
        assert!(steps[4].contains("Installing"));
    }

    /// A fetcher that takes its time: the binary arrives in four parts, a
    /// quarter of a second apart, as a download on a slow line does.
    fn slow_fetcher() -> Fetcher {
        fn fetch(request: FetchRequest) -> FetchFuture {
            Box::pin(async move {
                use std::io::Write;

                let body = stub_bodies().lock().unwrap().get(&request.url).cloned();
                let Some(bytes) = body else {
                    return Err(UpdateFailure::Download(format!(
                        "stub has nothing for {}",
                        request.url
                    )));
                };
                let io = |e: std::io::Error| UpdateFailure::Download(e.to_string());
                let mut file = fs::File::create(&request.dest).map_err(io)?;
                for part in bytes.chunks(bytes.len().div_ceil(4).max(1)) {
                    file.write_all(part).map_err(io)?;
                    file.flush().map_err(io)?;
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Ok(())
            })
        }
        Fetcher::from_fn(fetch)
    }

    /// While the binary arrives, its size on disk is reported against the
    /// size the release stated, so the window can draw how far it is.
    #[tokio::test]
    async fn a_download_reports_how_far_it_is_while_it_runs() {
        let dir = TempDir::new("download_progress");
        dir.file("winmedic.exe", "old");
        let mut plan = plan_for(&dir, "slow");
        let payload = vec![7u8; 4000];
        plan.download.size = payload.len() as u64;
        serve(&plan.download.binary_url, &payload);

        let probe = dir.path.join("probe");
        fs::write(&probe, &payload).unwrap();
        let digest = sha256_file(&probe).unwrap();
        fs::remove_file(&probe).unwrap();
        serve(
            &plan.download.checksum_url,
            format!("{}  {}\n", digest, plan.download.binary_name).as_bytes(),
        );

        let mock = MockCommandRunner::new();
        mock.add_response("powershell", CmdOutput::ok("WINMEDIC_SIG:NotSigned|"));

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        install(slow_fetcher(), &mock, &plan, Some(&tx))
            .await
            .unwrap();
        drop(tx);

        let mut seen = Vec::new();
        let mut steps_before_the_end = 0;
        while let Ok(progress) = rx.try_recv() {
            match progress {
                InstallProgress::Downloaded { received, total } => {
                    assert_eq!(total, 4000, "not the size the release stated");
                    seen.push(received);
                }
                InstallProgress::Step(_) if seen.last() != Some(&4000) => {
                    steps_before_the_end += 1;
                }
                InstallProgress::Step(_) => {}
            }
        }

        assert!(
            seen.iter().any(|received| (1..4000).contains(received)),
            "nothing was reported while the download ran: {seen:?}"
        );
        assert!(
            seen.windows(2).all(|pair| pair[0] <= pair[1]),
            "the download went backwards: {seen:?}"
        );
        assert_eq!(seen.last(), Some(&4000), "{seen:?}");
        // Only "Downloading ..." comes before the download is complete.
        assert_eq!(steps_before_the_end, 1);
    }

    // ------------------------------------------------------------- the seam

    #[tokio::test]
    async fn the_inert_service_installs_nothing() {
        let service = SelfUpdateService::default();
        assert!(!service.is_live());

        let dir = TempDir::new("inert");
        fs::write(dir.path.join("winmedic.exe"), "untouched").unwrap();
        let plan = plan_for(&dir, "inert");

        let err = service.install(plan, None).await.unwrap_err();
        assert_eq!(err, UpdateFailure::NotRequested);
        assert_eq!(
            fs::read_to_string(dir.path.join("winmedic.exe")).unwrap(),
            "untouched"
        );
        assert_eq!(dir.names(), vec!["winmedic.exe"]);
    }

    /// No test may build the real updater. `SelfUpdateService::real` and
    /// `Fetcher::curl` reach GitHub and then rename the running binary — in a
    /// test that binary is the test harness itself. Everything worth asserting
    /// is reachable through [`install`] with a stub [`Fetcher`], as the tests
    /// above do, so there is never a reason to reach for the real one.
    #[test]
    fn no_test_in_the_tree_builds_the_real_self_updater() {
        let mut offenders =
            crate::utils::test_guard::integration_test_lines_mentioning("SelfUpdateService::real(");
        offenders.extend(crate::utils::test_guard::integration_test_lines_mentioning(
            "Fetcher::curl(",
        ));

        assert!(
            offenders.is_empty(),
            "these tests would download and replace an executable; use install() with a              stub Fetcher instead: {:?}",
            offenders
        );
    }

    // ------------------------------------------------------------- naming

    #[test]
    fn a_hostile_tag_cannot_escape_the_executables_directory() {
        let exe = Path::new(r"C:\Tools\winmedic.exe");

        let staged = sibling(exe, STAGING_INFIX, "../../Windows/System32/evil").unwrap();
        assert_eq!(staged.parent(), Some(Path::new(r"C:\Tools")));
        assert_eq!(
            staged.file_name().unwrap().to_str().unwrap(),
            "winmedic.exe.new-.._.._Windows_System32_evil"
        );

        // An empty or entirely hostile tag still produces a usable name.
        let empty = sibling(exe, RETIRED_INFIX, "///").unwrap();
        assert_eq!(
            empty.file_name().unwrap().to_str().unwrap(),
            "winmedic.exe.old-___"
        );
    }

    #[test]
    fn staging_files_are_named_after_the_executable_they_replace() {
        // A user who renamed the binary must still get their leftovers cleaned.
        let exe = Path::new(r"C:\Tools\wm.exe");
        let staged = sibling(exe, STAGING_INFIX, "v0.3.3").unwrap();
        assert_eq!(
            staged.file_name().unwrap().to_str().unwrap(),
            "wm.exe.new-v0.3.3"
        );
        assert_eq!(
            with_suffix(&staged, ".sha256")
                .file_name()
                .unwrap()
                .to_str()
                .unwrap(),
            "wm.exe.new-v0.3.3.sha256"
        );
    }

    // --------------------------------------------------- H1 & failure paths

    #[tokio::test]
    async fn an_empty_staged_download_is_rejected() {
        let dir = TempDir::new("install_empty");
        fs::write(dir.path.join("winmedic.exe"), "old").unwrap();
        let plan = plan_for(&dir, "empty");
        serve(&plan.download.binary_url, b"");

        let mock = MockCommandRunner::new();
        let err = install(stub_fetcher(), &mock, &plan, None)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "DOWNLOAD");
        assert!(err.reason().contains("empty"), "{}", err.reason());
        assert_eq!(
            fs::read_to_string(dir.path.join("winmedic.exe")).unwrap(),
            "old"
        );
        assert_eq!(dir.names(), vec!["winmedic.exe"]);
    }

    #[tokio::test]
    async fn an_oversized_staged_download_is_rejected() {
        fn oversized_fetcher() -> Fetcher {
            fn fetch(request: FetchRequest) -> FetchFuture {
                Box::pin(async move {
                    let file = fs::File::create(&request.dest)
                        .map_err(|e| UpdateFailure::Download(e.to_string()))?;
                    file.set_len(MAX_UPDATE_BYTES + 1)
                        .map_err(|e| UpdateFailure::Download(e.to_string()))?;
                    Ok(())
                })
            }
            Fetcher::from_fn(fetch)
        }

        let dir = TempDir::new("install_oversized");
        fs::write(dir.path.join("winmedic.exe"), "old").unwrap();
        let plan = plan_for(&dir, "oversized");

        let mock = MockCommandRunner::new();
        let err = install(oversized_fetcher(), &mock, &plan, None)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "DOWNLOAD");
        assert!(err.reason().contains("ceiling"), "{}", err.reason());
        assert_eq!(
            fs::read_to_string(dir.path.join("winmedic.exe")).unwrap(),
            "old"
        );
        assert_eq!(dir.names(), vec!["winmedic.exe"]);
    }

    #[tokio::test]
    async fn valid_and_unknown_signatures_install_and_report_status() {
        for (ps_out, expected) in [
            (
                "WINMEDIC_SIG:Valid|CN=WinMedic Publisher",
                SignatureStatus::Valid("CN=WinMedic Publisher".to_string()),
            ),
            (
                "WINMEDIC_SIG:UnknownError|",
                SignatureStatus::Unknown(
                    "Get-AuthenticodeSignature returned 'UnknownError'".to_string(),
                ),
            ),
        ] {
            let label = match &expected {
                SignatureStatus::Valid(_) => "sig_valid",
                _ => "sig_unknown",
            };
            let dir = TempDir::new(label);
            fs::write(dir.path.join("winmedic.exe"), "old").unwrap();
            let plan = plan_for(&dir, label);

            let payload = b"new verified bytes";
            serve(&plan.download.binary_url, payload);
            let probe = dir.file("probe", "");
            fs::write(&probe, payload).unwrap();
            let digest = sha256_file(&probe).unwrap();
            fs::remove_file(&probe).unwrap();
            serve(
                &plan.download.checksum_url,
                format!("{}  {}\n", digest, plan.download.binary_name).as_bytes(),
            );

            let mock = MockCommandRunner::new();
            mock.add_response("powershell", CmdOutput::ok(ps_out));

            let installed = install(stub_fetcher(), &mock, &plan, None).await.unwrap();
            assert_eq!(installed.signature, expected);
            assert_eq!(
                fs::read_to_string(dir.path.join("winmedic.exe")).unwrap(),
                "new verified bytes"
            );
        }
    }

    /// When moving `staged -> target` fails AND restoring `retired -> exe`
    /// also fails, the error reports the recovery failure and tells the user
    /// where `retired` is parked.
    #[test]
    fn double_rename_failure_reports_unrecovered_retired_path() {
        let exe = Path::new(r"C:\Tools\winmedic.exe");
        let staged = Path::new(r"C:\Tools\winmedic.exe.new-v1");
        let retired = Path::new(r"C:\Tools\winmedic.exe.old-v1");

        let mut step = 0usize;
        let err = swap_in_place_with(exe, staged, retired, exe, |_from, _to| {
            step += 1;
            match step {
                1 => Ok(()),
                2 => Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "target locked",
                )),
                _ => Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "restore blocked",
                )),
            }
        })
        .unwrap_err();

        assert_eq!(err.kind(), "INSTALL");
        assert!(
            err.reason().contains("could not be put back"),
            "{}",
            err.reason()
        );
        assert!(
            err.reason().contains(&retired.display().to_string()),
            "{}",
            err.reason()
        );
    }

    #[cfg(windows)]
    #[test]
    fn open_staged_locked_blocks_concurrent_writes_while_allowing_reads() {
        let dir = TempDir::new("staged_lock");
        let staged = dir.file("winmedic.exe.new-v1", "verified bytes");

        let (mut held, size) = open_staged_locked(&staged, false).unwrap();
        assert_eq!(size, 14);

        // Another reader (such as PowerShell Authenticode check) can read it.
        assert_eq!(fs::read_to_string(&staged).unwrap(), "verified bytes");

        // Any writer or deleter is blocked while the lock is held.
        assert!(fs::OpenOptions::new().write(true).open(&staged).is_err());
        assert!(fs::remove_file(&staged).is_err());

        // Hashing through the held handle still succeeds.
        let expected = sha256_file(&staged).unwrap();
        assert_eq!(verify_held(&mut held, &expected).unwrap(), expected);
    }

    #[cfg(windows)]
    #[test]
    fn elevated_acl_check_rejects_user_writable_staged_and_manifest_files() {
        let dir = TempDir::new("staged_acl_reject");
        let staged = dir.file("winmedic.exe.new-v1", "verified bytes");
        let manifest = dir.file("m.sha256", &format!("{}  winmedic.exe\n", "a".repeat(64)));

        let staged_err = open_staged_locked(&staged, true).unwrap_err();
        assert!(
            staged_err.is_verification_failure(),
            "{}",
            staged_err.reason()
        );
        assert!(
            staged_err.reason().contains("can change"),
            "{}",
            staged_err.reason()
        );

        let manifest_err =
            read_checksum_manifest_with_acl(&manifest, "winmedic.exe", true).unwrap_err();
        assert!(
            manifest_err.is_verification_failure(),
            "{}",
            manifest_err.reason()
        );
        assert!(
            manifest_err.reason().contains("can change"),
            "{}",
            manifest_err.reason()
        );
    }

    #[cfg(windows)]
    #[test]
    fn canonicalize_install_exe_detects_winget_through_junction() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;

        let dir = TempDir::new("winget_canon");
        let pkg_dir = dir
            .path
            .join(r"WinGet\Packages\SecretLUL.WinMedic_Microsoft.Winget.Source_8wekyb3d8bbwe");
        fs::create_dir_all(&pkg_dir).unwrap();
        let pkg_exe = pkg_dir.join("winmedic.exe");
        fs::write(&pkg_exe, "bin").unwrap();

        let link_dir = dir.path.join(r"WinGet\Links");
        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link_dir)
            .arg(&pkg_dir)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success());

        let via_link = link_dir.join("winmedic.exe");
        assert!(!is_winget_install(&via_link));
        let canonical = canonicalize_install_exe(&via_link);
        assert!(
            is_winget_install(&canonical),
            "canonical path {} should be detected as WinGet",
            canonical.display()
        );
        let _ = fs::remove_dir(&link_dir);
    }

    #[test]
    fn relaunch_location_problem_rejects_user_writable_temp_file() {
        let dir = TempDir::new("relaunch_acl");
        let exe = dir.file("winmedic.exe", "MZ");
        assert!(relaunch_location_problem(&exe).is_some());
    }

    #[test]
    fn install_from_held_preserves_existing_target_on_already_exists_and_rolls_back() {
        let dir = TempDir::new("install_held_exists");
        let exe = dir.file("winmedic-v1.0.0.exe", "current running binary");
        let target = dir.file("winmedic-v1.1.0.exe", "pre-existing user file");
        let staged = dir.file("staged.bin", "new verified binary");
        let retired = dir.path.join("winmedic-v1.0.0.exe.old-v1.1.0");

        let mut held = fs::File::open(&staged).unwrap();
        let err = install_from_held(&exe, &mut held, &retired, &target).unwrap_err();
        assert_eq!(err.kind(), "INSTALL");
        assert!(
            err.reason().contains("the installed version was put back"),
            "{}",
            err.reason()
        );

        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "pre-existing user file",
            "pre-existing target must not be deleted when create_new fails with AlreadyExists"
        );
        assert_eq!(
            fs::read_to_string(&exe).unwrap(),
            "current running binary",
            "retired binary must roll back cleanly to exe"
        );
        assert!(!retired.exists(), "retired path should be restored to exe");
    }

    #[test]
    fn newline_injected_subject_cannot_spoof_valid_signature() {
        // Untrusted cert whose Subject CN embeds a literal LF/CRLF + forged WINMEDIC_SIG:Valid line.
        for forged in [
            "WINMEDIC_SIG:UnknownError|CN=Evil\nWINMEDIC_SIG:Valid|CN=Trusted",
            "WINMEDIC_SIG:UnknownError|CN=Evil\r\nWINMEDIC_SIG:Valid|CN=Trusted",
            "WINMEDIC_SIG:NotTrusted|CN=Attacker\nWINMEDIC_SIG:NotSigned|",
            "WINMEDIC_SIG:HashMismatch|CN=Bad\rWINMEDIC_SIG:Valid|CN=Good",
        ] {
            assert!(
                matches!(parse_signature_output(forged), SignatureStatus::Invalid(_)),
                "forged output must fail closed as Invalid: {forged:?}"
            );
        }

        // After the PowerShell script flattens CR/LF to spaces, the real status
        // before the first `|` still governs the verdict.
        assert_eq!(
            parse_signature_output(
                "WINMEDIC_SIG:UnknownError|CN=Evil WINMEDIC_SIG:Valid|CN=Trusted"
            ),
            SignatureStatus::Invalid(
                "UnknownError, signed by CN=Evil WINMEDIC_SIG:Valid|CN=Trusted".to_string()
            )
        );
    }

    #[tokio::test]
    async fn authenticode_script_strips_newlines_and_parses_cleanly() {
        let script = authenticode_script(r"C:\ProgramData\WinMedic\staging\winmedic.new");
        assert!(script.contains("-replace '[\\r\\n\\0]+', ' '"), "{script}");
        assert_eq!(
            crate::utils::cmd::powershell_parse_errors(&script).await,
            0,
            "{script}"
        );
    }

    #[tokio::test]
    async fn newline_injected_signature_blocks_install() {
        let dir = TempDir::new("install_sig_inject");
        fs::write(dir.path.join("winmedic.exe"), "the old build").unwrap();
        let plan = plan_for(&dir, "siginject");

        let payload = b"self-signed with newline subject";
        serve(&plan.download.binary_url, payload);
        let probe = dir.file("probe", "");
        fs::write(&probe, payload).unwrap();
        let digest = sha256_file(&probe).unwrap();
        fs::remove_file(&probe).unwrap();
        serve(
            &plan.download.checksum_url,
            format!("{}  {}\n", digest, plan.download.binary_name).as_bytes(),
        );

        let mock = MockCommandRunner::new();
        mock.add_response(
            "powershell",
            CmdOutput::ok("WINMEDIC_SIG:UnknownError|CN=Evil\nWINMEDIC_SIG:Valid|CN=Trusted"),
        );

        let err = install(stub_fetcher(), &mock, &plan, None)
            .await
            .unwrap_err();
        assert!(err.is_verification_failure(), "{err:?}");
        assert_eq!(
            fs::read_to_string(dir.path.join("winmedic.exe")).unwrap(),
            "the old build"
        );
        assert_eq!(dir.names(), vec!["winmedic.exe"]);
    }

    #[cfg(windows)]
    #[test]
    fn ensure_admin_staging_dir_rejects_junction_parent_before_creating_staging() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let dir = TempDir::new("staging_junction");
        let fake_program_data = dir.path.join("ProgramData");
        let victim = dir.path.join("victim");
        fs::create_dir_all(&fake_program_data).unwrap();
        fs::create_dir_all(&victim).unwrap();
        let junction = fake_program_data.join("WinMedic");

        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&victim)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success());

        let err = ensure_admin_staging_dir_at(&fake_program_data)
            .err()
            .expect("junction at WinMedic must be rejected");
        assert!(
            err.reason().contains("link or junction"),
            "{}",
            err.reason()
        );
        assert!(
            !victim.join("staging").exists(),
            "staging directory must never be created inside junction target"
        );

        let _ = fs::remove_dir(&junction);
    }

    #[test]
    fn is_update_leftover_matches_case_insensitively() {
        assert!(is_update_leftover(
            "winmedic.exe.old-v0.19.0",
            "WinMedic.EXE",
            &[STAGING_INFIX, RETIRED_INFIX]
        ));
        assert!(is_update_leftover(
            "WINMEDIC.EXE.OLD-v0.19.0",
            "winmedic.exe",
            &[STAGING_INFIX, RETIRED_INFIX]
        ));
        assert!(is_update_leftover(
            "WinMedic-V0.4.1.EXE.NEW-v0.5.0",
            "winmedic.exe",
            &[STAGING_INFIX, RETIRED_INFIX]
        ));
        assert!(!is_update_leftover(
            "other.exe.old-v0.19.0",
            "WinMedic.exe",
            &[STAGING_INFIX, RETIRED_INFIX]
        ));
    }

    #[cfg(windows)]
    #[test]
    fn clean_leftovers_resolved_sweeps_winget_package_dir_through_link() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let dir = TempDir::new("winget_sweep");
        let pkg_dir = dir
            .path
            .join(r"WinGet\Packages\SecretLUL.WinMedic_Microsoft.Winget.Source_8wekyb3d8bbwe");
        fs::create_dir_all(&pkg_dir).unwrap();
        let pkg_exe = pkg_dir.join("winmedic.exe");
        let retired = pkg_dir.join("winmedic.exe.old-v0.19.0");
        fs::write(&pkg_exe, "new").unwrap();
        fs::write(&retired, "old 16MB binary").unwrap();

        let link_dir = dir.path.join(r"WinGet\Links");
        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link_dir)
            .arg(&pkg_dir)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success());

        // Simulate launching through WinGet\Links\WinMedic.exe (different casing too).
        let via_link = link_dir.join("WinMedic.exe");
        let (resolved, removed) = clean_leftovers_resolved(&via_link);
        assert!(is_winget_install(&resolved), "{}", resolved.display());
        assert_eq!(removed, 1);
        assert!(
            !retired.exists(),
            "retired .old-* binary inside WinGet Packages dir must be cleaned"
        );
        assert!(pkg_exe.exists(), "active binary must remain");

        let _ = fs::remove_dir(&link_dir);
    }

    #[cfg(windows)]
    #[test]
    fn clean_leftovers_and_delete_retired_reject_junction_parent_and_planted_reparse_entries() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let dir = TempDir::new("leftovers_junction_hardening");
        let victim = dir.path.join("victim");
        fs::create_dir_all(&victim).unwrap();
        let victim_file = victim.join("winmedic.exe.old-v0.19.0");
        fs::write(&victim_file, "must-survive").unwrap();

        // 1. Junction at parent dir (`WinGet\Links -> victim`): both `clean_leftovers`
        //    and `delete_retired` must refuse to traverse or delete anything in `victim` (#11).
        let fake_links = dir.path.join(r"WinGet\Links");
        fs::create_dir_all(fake_links.parent().unwrap()).unwrap();
        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&fake_links)
            .arg(&victim)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success());

        let via_junction = fake_links.join("winmedic.exe");
        assert_eq!(clean_leftovers(&via_junction), 0);
        assert!(update_leftovers(&via_junction).is_empty());
        assert!(!delete_retired(&via_junction, 1, Duration::from_millis(1)));
        assert!(
            victim_file.exists(),
            "victim file behind junctioned parent must never be deleted"
        );
        let _ = fs::remove_dir(&fake_links);

        // 2. Planted reparse point named `winmedic.exe.old-v0.19.0` inside a real
        //    directory must be ignored and never deleted.
        let real_links = dir.path.join(r"WinGet\RealLinks");
        fs::create_dir_all(&real_links).unwrap();
        let exe = real_links.join("winmedic.exe");
        fs::write(&exe, "bin").unwrap();
        let planted_junction = real_links.join("winmedic.exe.old-v0.19.0");
        let made2 = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&planted_junction)
            .arg(&victim)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made2.status.success());

        assert_eq!(clean_leftovers(&exe), 0);
        assert!(update_leftovers(&exe).is_empty());
        assert!(delete_retired(&exe, 1, Duration::from_millis(1)));
        assert!(
            planted_junction.symlink_metadata().is_ok(),
            "planted reparse entry must not be removed"
        );
        assert!(
            victim_file.exists(),
            "victim directory behind planted reparse entry must stay untouched"
        );

        let _ = fs::remove_dir(&planted_junction);
    }
}
