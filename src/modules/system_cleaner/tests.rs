use super::sweep::clean_filtered;
use super::winsxs::{
    ANALYSIS_STARTS_AT, ANALYSIS_WAITS_AT, WINSXS_UNPARSEABLE_NOT_CHECKED, analysis_percent,
};
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::test_tmp::TempDir;
use std::fs::{File, create_dir_all};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

const TEST_MB: u64 = 1;
const TEST_BYTES: u64 = TEST_MB * 1024 * 1024;
const REBOOT_BIN: &[u8] =
    include_bytes!("../../../tests/fixtures/console/dism_analyze_reboot_pending.bin");
const ELEV_BIN: &[u8] =
    include_bytes!("../../../tests/fixtures/console/dism_elevation_required_english.bin");

// All cleaner tests must sandbox every filesystem root inside a temp dir.
fn sandboxed(dir: &TempDir, runner: Arc<dyn CommandRunner>) -> SystemCleanerModule {
    sandboxed_mb(dir, runner, ModuleConfig::default().temp_clean_threshold_mb)
}

fn sandboxed_mb(dir: &TempDir, runner: Arc<dyn CommandRunner>, mb: u64) -> SystemCleanerModule {
    let cfg = ModuleConfig {
        temp_clean_threshold_mb: mb,
        ..ModuleConfig::default()
    };
    SystemCleanerModule::with_runner_and_paths(cfg, runner, CleanerPaths::rooted_at(dir.path()))
}

fn payload() -> Vec<u8> {
    vec![0u8; TEST_BYTES as usize + 1]
}

fn dism_out(pkgs: u32) -> CmdOutput {
    CmdOutput::ok(format!(
        "Explorer Reported Size of Component Store : 12.86 GB\n\
         Number of Reclaimable Packages : {pkgs}\n\
         Component Store Cleanup Recommended : Yes\n"
    ))
}

fn reboot_out() -> CmdOutput {
    CmdOutput::with_output(3010, crate::utils::decode::decode_output(REBOOT_BIN), "")
}

fn cbs(ts: &str, keys: u32, ft: u64, pending: bool) -> ComponentStoreState {
    ComponentStoreState {
        last_modified_utc: ts.into(),
        packages_subkeys: keys,
        packages_last_write_ft: ft,
        pending_servicing: pending,
    }
}

fn dism_cmds(m: &MockCommandRunner) -> Vec<String> {
    m.executed()
        .into_iter()
        .filter(|c| c.contains("dism.exe"))
        .collect()
}

fn analyze_n(m: &MockCommandRunner) -> usize {
    m.executed()
        .iter()
        .filter(|c| c.contains("/AnalyzeComponentStore"))
        .count()
}

fn winsxs_mock(init: CmdOutput, clean: CmdOutput, after: Option<CmdOutput>) -> MockCommandRunner {
    let m = MockCommandRunner::new();
    m.add_response("AnalyzeComponentStore", init);
    m.add_response("StartComponentCleanup", clean);
    if let Some(out) = after {
        m.add_response_after("StartComponentCleanup", "AnalyzeComponentStore", out);
    }
    m
}

fn data_file(td: &TempDir, name: &str) -> PathBuf {
    CleanerPaths::rooted_at(td.path())
        .data_dir
        .unwrap()
        .join(name)
}

async fn winsxs_issue(td: &TempDir, pkgs: u32) -> Option<Issue> {
    let m = MockCommandRunner::new();
    m.add_response("AnalyzeComponentStore", dism_out(pkgs));
    let issues = sandboxed(td, Arc::new(m)).scan(None).await.unwrap();
    issues.into_iter().find(|i| i.id == "sys_clean_winsxs")
}

#[cfg(windows)]
fn mk_junction(link: &Path, target: &Path) {
    use std::os::windows::process::CommandExt;
    let norm = |p: &Path| p.to_string_lossy().replace('/', "\\");
    let cmd = crate::utils::cmd::system_program("cmd.exe").unwrap();
    let out = std::process::Command::new(cmd)
        .args(["/c", "mklink", "/J"])
        .arg(norm(link))
        .arg(norm(target))
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}

#[cfg(windows)]
fn set_ro(path: &Path, ro: bool) {
    let mut p = std::fs::metadata(path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    p.set_readonly(ro);
    let _ = std::fs::set_permissions(path, p);
}

#[cfg(windows)]
fn lock_excl(path: &Path) -> File {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(path)
        .unwrap()
}

/// `path` as if it had been created and last changed `created` and `modified` ago.
pub(crate) fn written_ago(path: &Path, created: Duration, modified: Duration) {
    use std::os::windows::fs::FileTimesExt;
    let now = std::time::SystemTime::now();
    let t = std::fs::FileTimes::new()
        .set_created(now - created)
        .set_modified(now - modified);
    let f = File::options().write(true).open(path).unwrap();
    f.set_times(t).unwrap();
}

#[test]
fn parse_winsxs_locales_zero_unparseable_and_boundaries() {
    let en = concat!(
        "Explorer Reported Size of Component Store : 8.12 GB\n",
        "Backups and Disabled Features : 2.50 GB\n",
        "Cache and Temporary Data : 0.85 GB\n",
        "Number of Reclaimable Packages : 3\n",
        "Component Store Cleanup Recommended : Yes\n",
    );
    let de = concat!(
        "Größe des Komponentenspeichers laut Explorer : 9.45 GB\n",
        "Sicherungen und deaktivierte Features : 3.15 GB\n",
        "Cache und temporäre Daten : 0.65 GB\n",
        "Anzahl der wiederverwendbaren Pakete : 5\n",
        "Bereinigung des Komponentenspeichers empfohlen : Ja\n",
    );
    let crlf = "  Explorer Reported Size of Component Store  :  12.34 GB  \r\n\
                Number of Reclaimable Packages  :  99  \r\n\
                Component Store Cleanup Recommended  :  yEs  \r\n";
    let no_c = "Number of Reclaimable Packages : 0\nComponent Store Cleanup Recommended : No\n";
    let yes0 = "Component Store Cleanup Recommended : Yes\nNumber of Reclaimable Packages : 0\n";
    let huge =
        "Component Store Cleanup Recommended : Yes\nNumber of Reclaimable Packages : 999999\n";
    let cases = [
        (en, true, 3, Some(3), Some("8.12 GB")),
        (de, true, 5, Some(5), Some("9.45 GB")),
        (crlf, true, 99, Some(99), Some("12.34 GB")),
        (no_c, false, 0, Some(0), None),
        (yes0, true, 0, Some(0), None),
        (huge, true, 999_999, Some(999_999), None),
        (
            "Nombre de packages récupérables : 4\n",
            false,
            0,
            None,
            None,
        ),
        ("", false, 0, None, None),
        ("Random\n123", false, 0, None, None),
        ("Error: 0x800f0806\n", false, 0, None, None),
    ];
    for (inp, rec, pkgs, parsed, size) in cases {
        let a = parse_winsxs_analysis(inp);
        assert_eq!((a.cleanup_recommended, a.reclaimable_packages), (rec, pkgs));
        assert_eq!(
            (a.parsed_reclaimable_packages, a.reported_size.as_deref()),
            (parsed, size)
        );
    }
    let a_en = parse_winsxs_analysis(en);
    assert_eq!(
        (a_en.backups_size.as_deref(), a_en.cache_size.as_deref()),
        (Some("2.50 GB"), Some("0.85 GB"))
    );
}

#[tokio::test]
async fn winsxs_unparseable_and_norestart_contracts() {
    let td = TempDir::new("winsxs_unparseable");
    let paths = CleanerPaths::rooted_at(td.path());
    paths.remember_packages_left(Some(2));
    let m = MockCommandRunner::healthy_pc()
        .with_override("AnalyzeComponentStore", CmdOutput::ok("Foreign output\r\n"));
    let mod1 = sandboxed(&td, Arc::new(m));
    assert!(
        mod1.scan(None)
            .await
            .unwrap()
            .iter()
            .all(|i| i.id != "sys_clean_winsxs")
    );
    assert_eq!(mod1.not_checked(), [WINSXS_UNPARSEABLE_NOT_CHECKED]);
    assert_eq!(paths.packages_left_by_last_cleanup(), Some(2));
    let m2 = winsxs_mock(CmdOutput::ok("Foreign\r\n"), CmdOutput::ok("ok"), None);
    let _ = sandboxed(&td, Arc::new(m2))
        .fix("sys_clean_winsxs", None)
        .await
        .unwrap();
    assert_eq!(paths.packages_left_by_last_cleanup(), Some(2));

    // DISM runs last after WAITED_FOR_POWERSHELL.
    let last = MockCommandRunner::with_default_success();
    sandboxed(&td, Arc::new(last.clone()))
        .scan(None)
        .await
        .unwrap();
    let exec = last.executed();
    let pos = exec
        .iter()
        .position(|c| c.contains("AnalyzeComponentStore"))
        .unwrap();
    assert_eq!(pos, exec.len() - 1);
    assert_eq!(exec[pos - 1], MockCommandRunner::WAITED_FOR_POWERSHELL);

    // Recommended=Yes with 0 raises nothing; Recommended=No with 4 raises finding.
    assert!(winsxs_issue(&td, 0).await.is_none());
    let nr = MockCommandRunner::new();
    let nr_out = "Number of Reclaimable Packages : 4\nComponent Store Cleanup Recommended : No\n";
    nr.add_response("AnalyzeComponentStore", CmdOutput::ok(nr_out));
    let has = sandboxed(&td, Arc::new(nr)).scan(None).await.unwrap();
    assert!(has.iter().any(|i| i.id == "sys_clean_winsxs"));

    // Happy path + /NoRestart on every DISM invocation.
    let td2 = TempDir::new("winsxs_ok");
    let r = winsxs_mock(dism_out(2), CmdOutput::ok("ok"), Some(dism_out(0)));
    let m = sandboxed(&td2, Arc::new(r.clone()));
    let i = m
        .scan(None)
        .await
        .unwrap()
        .into_iter()
        .find(|x| x.id == "sys_clean_winsxs")
        .unwrap();
    assert_eq!(
        (i.severity, i.pace),
        (Severity::Warning, Some(RepairPace::Minutes))
    );
    assert!(i.frees_unmeasured && i.deletes_files);
    assert!(matches!(
        m.repair("sys_clean_winsxs", None).await.unwrap(),
        Repaired::Changed(_)
    ));
    let cmds = dism_cmds(&r);
    assert_eq!(cmds.len(), 3);
    assert!(cmds.iter().all(|c| c.contains(" /NoRestart ")));
}

#[tokio::test]
async fn winsxs_leftover_note_and_recount_lifecycle() {
    let td = TempDir::new("winsxs_left");
    let m = winsxs_mock(dism_out(2), CmdOutput::ok("ok"), None);
    let mod1 = sandboxed(&td, Arc::new(m.clone()));
    assert!(
        mod1.scan(None)
            .await
            .unwrap()
            .iter()
            .any(|i| i.id == "sys_clean_winsxs")
    );
    let res = mod1.repair("sys_clean_winsxs", None).await.unwrap();
    assert!(matches!(res, Repaired::NothingToRemove(_)));
    assert_eq!(dism_cmds(&m).len(), 3);
    assert!(winsxs_issue(&td, 2).await.is_none());
    assert!(winsxs_issue(&td, 3).await.is_some());

    let paths = CleanerPaths::rooted_at(td.path());
    paths.remember_packages_left(Some(2));
    assert!(winsxs_issue(&td, 0).await.is_none());
    assert_eq!(paths.packages_left_by_last_cleanup(), None);
    assert!(winsxs_issue(&td, 2).await.is_some());
    std::fs::create_dir_all(paths.data_dir.as_ref().unwrap()).unwrap();
    std::fs::write(data_file(&td, WINSXS_PACKAGES_LEFT_FILE), b"\xff\xfe2").unwrap();
    assert!(winsxs_issue(&td, 2).await.is_some());

    let tdp = TempDir::new("winsxs_part");
    let mp = winsxs_mock(dism_out(4), CmdOutput::ok("ok"), Some(dism_out(2)));
    sandboxed(&tdp, Arc::new(mp))
        .fix("sys_clean_winsxs", None)
        .await
        .unwrap();
    assert!(winsxs_issue(&tdp, 2).await.is_none());

    // Used scan_count forces recount (6 total); ZERO max_age forces recount (4 total).
    let tdr = TempDir::new("winsxs_rc");
    let r = winsxs_mock(dism_out(4), CmdOutput::ok("ok"), Some(dism_out(0)));
    let mr = sandboxed(&tdr, Arc::new(r.clone()));
    mr.scan(None).await.unwrap();
    assert!(matches!(
        mr.repair("sys_clean_winsxs", None).await.unwrap(),
        Repaired::Changed(_)
    ));
    mr.repair("sys_clean_winsxs", None).await.unwrap();
    assert_eq!(dism_cmds(&r).len(), 6);
    assert!(dism_cmds(&r)[3].contains("AnalyzeComponentStore"));

    let tdo = TempDir::new("winsxs_old");
    let r2 = winsxs_mock(dism_out(4), CmdOutput::ok("ok"), Some(dism_out(0)));
    let m2 = sandboxed(&tdo, Arc::new(r2.clone())).with_scan_count_max_age(Duration::ZERO);
    m2.scan(None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    m2.repair("sys_clean_winsxs", None).await.unwrap();
    assert_eq!(dism_cmds(&r2).len(), 4);
}

#[tokio::test]
async fn winsxs_stream_cancel_and_timeout() {
    use tokio::sync::Notify;

    let stdout = String::from_utf8_lossy(REBOOT_BIN).into_owned();
    let mock = winsxs_mock(
        dism_out(4),
        CmdOutput::ok("[==100.0%==]\r\nok"),
        Some(CmdOutput::with_output(3010, stdout, "")),
    );
    let td = TempDir::new("winsxs_stream");
    let m = sandboxed(&td, Arc::new(mock));
    m.scan(None).await.unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    m.repair("sys_clean_winsxs", Some(tx)).await.unwrap();
    let mut events = Vec::new();
    while let Some(p) = rx.recv().await {
        events.push(p);
    }
    let idx = events
        .iter()
        .position(|p| p.step_description.contains("Verifying WinSxS"))
        .unwrap();
    let tail = &events[idx + 1..];
    assert!(
        tail.iter()
            .filter_map(|p| p.console_line.as_deref())
            .any(|l| l.contains("4.7%"))
    );
    assert!(tail.iter().all(|p| p.step_description.is_empty()));

    struct BlockRunner(Arc<Notify>, bool);
    #[async_trait::async_trait]
    impl CommandRunner for BlockRunner {
        async fn run(&self, _: &str, _: &[&str], _: Duration) -> Result<CmdOutput, String> {
            Ok(dism_out(3))
        }
        async fn run_streaming(
            &self,
            _: &str,
            a: &[&str],
            _: Option<Sender<String>>,
            _: Duration,
        ) -> Result<CmdOutput, String> {
            let is_clean = a.contains(&"/StartComponentCleanup");
            if is_clean == self.1 {
                self.0.notify_one();
                std::future::pending::<()>().await;
                unreachable!()
            }
            Ok(CmdOutput::ok("ok"))
        }
    }

    for block_clean in [false, true] {
        let n = Arc::new(Notify::new());
        let mod_c = Arc::new(sandboxed(
            &TempDir::new("wc"),
            Arc::new(BlockRunner(n.clone(), block_clean)),
        ));
        mod_c.scan(None).await.unwrap();
        let tok = CancellationToken::new();
        let (mc, tc) = (mod_c.clone(), tok.clone());
        let task =
            tokio::spawn(async move { mc.repair_cancellable("sys_clean_winsxs", None, tc).await });
        n.notified().await;
        tok.cancel();
        let got = task.await.unwrap();
        if block_clean {
            assert_eq!(got, None);
        } else {
            assert!(matches!(got, Some(Ok(Repaired::Changed(_)))));
        }
    }

    let tm = MockCommandRunner::new();
    let seq = [
        Ok(dism_out(2)),
        Err("Command 'dism.exe' timed out after 180s".into()),
    ];
    tm.add_sequence("AnalyzeComponentStore", seq);
    tm.add_response("StartComponentCleanup", CmdOutput::ok("ok"));
    let mt =
        sandboxed(&TempDir::new("wt"), Arc::new(tm)).with_verify_timeout(Duration::from_secs(180));
    mt.scan(None).await.unwrap();
    assert!(matches!(
        mt.repair("sys_clean_winsxs", None).await,
        Ok(Repaired::Changed(_))
    ));
}

#[tokio::test]
async fn winsxs_errors_3010_and_progress_bar() {
    for (code, err) in [(1, "0x800f0806"), (5, "Access denied"), (87, "parameter")] {
        let m = MockCommandRunner::new();
        m.add_response("StartComponentCleanup", CmdOutput::failed(code, err));
        let td = TempDir::new("wf");
        assert!(
            sandboxed(&td, Arc::new(m))
                .fix("sys_clean_winsxs", None)
                .await
                .is_err()
        );
    }
    let elev = String::from_utf8_lossy(ELEV_BIN).into_owned();
    let r = MockCommandRunner::healthy_pc().with_override(
        "AnalyzeComponentStore",
        CmdOutput::with_output(740, elev.clone(), ""),
    );
    r.add_response_after(
        "AnalyzeComponentStore",
        "AnalyzeComponentStore",
        dism_out(0),
    );
    let td = TempDir::new("w740");
    let m = sandboxed(&td, Arc::new(r));
    assert!(
        m.scan(None)
            .await
            .unwrap()
            .iter()
            .all(|i| i.id != "sys_clean_winsxs")
    );
    assert_eq!(m.not_checked().len(), 1);
    m.scan(None).await.unwrap();
    assert!(m.not_checked().is_empty());

    // Real 3010 fixture + note clearing & cache skipping on 3010 cleanup/verification.
    let r3 = winsxs_mock(
        reboot_out(),
        CmdOutput::with_output(3010, "ok", ""),
        Some(dism_out(0)),
    );
    let m3 = sandboxed(&TempDir::new("w3010"), Arc::new(r3));
    assert!(
        m3.scan(None)
            .await
            .unwrap()
            .iter()
            .any(|i| i.id == "sys_clean_winsxs")
    );
    assert!(matches!(
        m3.repair("sys_clean_winsxs", None).await.unwrap(),
        Repaired::Changed(_)
    ));

    for (cc, ac, ap, changed) in [
        (3010, 3010, 3, true),
        (3010, 0, 2, true),
        (0, 3010, 4, false),
        (0, 3010, 2, true),
    ] {
        let init = if ap == 2 { 5 } else { ap };
        let after =
            CmdOutput::with_output(ac, format!("Number of Reclaimable Packages : {ap}\n"), "");
        let runner = winsxs_mock(
            dism_out(init),
            CmdOutput::with_output(cc, "ok", ""),
            Some(after),
        );
        let t = TempDir::new("w3c");
        let mm = sandboxed(&t, Arc::new(runner))
            .with_store_probe(|| Some(cbs("t1", 5000, 1000, false)))
            .with_clock(|| 1_765_000_000);
        mm.scan(None).await.unwrap();
        CleanerPaths::rooted_at(t.path()).remember_packages_left(Some(9));
        let rep = mm.repair("sys_clean_winsxs", None).await.unwrap();
        assert_eq!(matches!(rep, Repaired::Changed(_)), changed);
        assert!(!data_file(&t, WINSXS_PACKAGES_LEFT_FILE).exists());
        assert!(!data_file(&t, WINSXS_ANALYSIS_CACHE_FILE).exists());
    }

    // Analysis bar math + monotonic updates + note written only on finished runs.
    let exp = Duration::from_secs(292);
    for (s, e, pct) in [
        (0, exp, ANALYSIS_STARTS_AT),
        (146, exp, 52),
        (292, exp, ANALYSIS_WAITS_AT),
        (5, Duration::ZERO, ANALYSIS_WAITS_AT),
    ] {
        assert_eq!(analysis_percent(Duration::from_secs(s), e), pct);
    }
    struct Slow(MockCommandRunner);
    #[async_trait::async_trait]
    impl CommandRunner for Slow {
        async fn run(&self, p: &str, a: &[&str], l: Duration) -> Result<CmdOutput, String> {
            if a.contains(&"/AnalyzeComponentStore") {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            self.0.run(p, a, l).await
        }
        async fn run_streaming(
            &self,
            p: &str,
            a: &[&str],
            t: Option<Sender<String>>,
            l: Duration,
        ) -> Result<CmdOutput, String> {
            self.0.run_streaming(p, a, t, l).await
        }
    }
    let tdb = TempDir::new("wb");
    let note = data_file(&tdb, WINSXS_ANALYSIS_SECONDS_FILE);
    create_dir_all(note.parent().unwrap()).unwrap();
    let ref_m = MockCommandRunner::new();
    ref_m.add_response("AnalyzeComponentStore", CmdOutput::with_output(740, "", ""));
    sandboxed(&tdb, Arc::new(ref_m)).scan(None).await.unwrap();
    assert!(!note.exists());
    std::fs::write(&note, "2").unwrap();
    let ok_m = MockCommandRunner::new();
    ok_m.add_response("AnalyzeComponentStore", dism_out(2));
    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    sandboxed(&tdb, Arc::new(Slow(ok_m)))
        .with_analysis_tick(Duration::from_millis(40))
        .scan(Some(tx))
        .await
        .unwrap();
    let pcts: Vec<u8> = std::iter::from_fn(|| rx.try_recv().ok())
        .map(|p| p.progress_percent)
        .collect();
    assert!(pcts.is_sorted() && std::fs::read_to_string(&note).unwrap() == "0");
}

#[tokio::test]
async fn winsxs_cache_and_cbs_hive_probe() {
    use crate::modules::system_cleaner::winsxs::read_component_store_state_from_root;
    use winreg::RegKey;

    let m = winsxs_mock(dism_out(8), CmdOutput::ok("ok"), None);
    let td = TempDir::new("wcache");
    let now = Arc::new(AtomicI64::new(1_765_000_000));
    let st = Arc::new(Mutex::new(Some(cbs("t0", 5162, 1000, false))));
    let (nr, sr) = (now.clone(), st.clone());
    let mod_c = sandboxed(&td, Arc::new(m.clone()))
        .with_store_probe(move || sr.lock().unwrap().clone())
        .with_clock(move || nr.load(Ordering::SeqCst));
    mod_c.scan(None).await.unwrap();
    assert!(data_file(&td, WINSXS_ANALYSIS_CACHE_FILE).exists());
    now.fetch_add(3600, Ordering::SeqCst);
    mod_c.scan(None).await.unwrap();
    assert_eq!(analyze_n(&m), 1);
    mod_c.fix("sys_clean_winsxs", None).await.unwrap();
    assert_eq!(analyze_n(&m), 2);

    let ttl = WINSXS_CACHE_MAX_AGE.as_secs() as i64 + 1;
    for (next, dt, exp) in [
        (cbs("t1", 5162, 1000, false), 0, 3),
        (cbs("t1", 5163, 1000, false), 0, 4),
        (cbs("t1", 5163, 2000, false), 0, 5),
        (cbs("t1", 5163, 2000, true), 0, 6),
        (cbs("t1", 5163, 2000, false), 0, 7),
        (cbs("t1", 5163, 2000, false), ttl, 8),
        (cbs("t1", 5163, 2000, false), -60, 9),
    ] {
        *st.lock().unwrap() = Some(next);
        now.fetch_add(dt, Ordering::SeqCst);
        mod_c.scan(None).await.unwrap();
        assert_eq!(analyze_n(&m), exp);
    }

    // Cleanup warms post-cleanup cache; failed verification drops old cache; 3010/race skip write.
    let tdw = TempDir::new("wwarm");
    let mw = winsxs_mock(dism_out(8), CmdOutput::ok("ok"), Some(dism_out(2)));
    let mwr = mw.clone();
    let modw = sandboxed(&tdw, Arc::new(mw.clone()))
        .with_store_probe(move || {
            let done = mwr
                .executed()
                .iter()
                .any(|c| c.contains("/StartComponentCleanup"));
            Some(if done {
                cbs("t2", 4976, 2000, false)
            } else {
                cbs("t1", 5162, 1000, false)
            })
        })
        .with_clock(|| 1_765_000_000);
    modw.scan(None).await.unwrap();
    modw.fix("sys_clean_winsxs", None).await.unwrap();
    assert!(
        modw.scan(None)
            .await
            .unwrap()
            .iter()
            .all(|i| i.id != "sys_clean_winsxs")
    );
    assert_eq!(analyze_n(&mw), 2);

    let tdf = TempDir::new("wdrop");
    let mf = winsxs_mock(
        dism_out(8),
        CmdOutput::ok("ok"),
        Some(CmdOutput::failed(1, "err")),
    );
    let modf = sandboxed(&tdf, Arc::new(mf))
        .with_store_probe(|| Some(cbs("t1", 1, 1, false)))
        .with_clock(|| 100);
    modf.scan(None).await.unwrap();
    modf.fix("sys_clean_winsxs", None).await.unwrap();
    assert!(!data_file(&tdf, WINSXS_ANALYSIS_CACHE_FILE).exists());

    let tdn = TempDir::new("wnowrite");
    let m30 = MockCommandRunner::new();
    m30.add_response("AnalyzeComponentStore", reboot_out());
    sandboxed(&tdn, Arc::new(m30))
        .with_store_probe(|| Some(cbs("t1", 1, 1, false)))
        .with_clock(|| 100)
        .scan(None)
        .await
        .unwrap();
    assert!(!data_file(&tdn, WINSXS_ANALYSIS_CACHE_FILE).exists());

    let mrc = MockCommandRunner::new();
    mrc.add_response("AnalyzeComponentStore", dism_out(4));
    let cnt = Arc::new(AtomicUsize::new(0));
    sandboxed(&tdn, Arc::new(mrc))
        .with_store_probe(move || {
            Some(cbs(
                if cnt.fetch_add(1, Ordering::SeqCst) == 0 {
                    "a"
                } else {
                    "b"
                },
                1,
                1,
                false,
            ))
        })
        .with_clock(|| 100)
        .scan(None)
        .await
        .unwrap();
    assert!(!data_file(&tdn, WINSXS_ANALYSIS_CACHE_FILE).exists());

    // App-hive CBS probe: missing key/ts, quiet, RebootPending, Exclusive, WU RebootRequired.
    let hive = TempDir::new("cbs_hive");
    let root = RegKey::load_app_key(hive.path().join("cbs.dat"), false).unwrap();
    assert_eq!(read_component_store_state_from_root(&root), None);
    let (ck, _) = root
        .create_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing")
        .unwrap();
    let (pk, _) = ck.create_subkey("Packages").unwrap();
    pk.create_subkey("P1").unwrap();
    assert_eq!(read_component_store_state_from_root(&root), None);
    ck.set_value("LastModified_UTC", &"2026/12/13/09:38:48")
        .unwrap();
    let (rp, _) = ck.create_subkey("RebootPending").unwrap();
    let (sp, _) = ck.create_subkey("SessionsPending").unwrap();
    sp.set_value("Exclusive", &0u32).unwrap();
    assert!(
        read_component_store_state_from_root(&root)
            .unwrap()
            .is_cacheable()
    );
    rp.set_value("Pending", &1u32).unwrap();
    assert!(
        !read_component_store_state_from_root(&root)
            .unwrap()
            .is_cacheable()
    );
    rp.delete_value("Pending").unwrap();
    sp.set_value("Exclusive", &1u32).unwrap();
    assert!(
        read_component_store_state_from_root(&root)
            .unwrap()
            .pending_servicing
    );
    sp.set_value("Exclusive", &0u32).unwrap();
    root.create_subkey(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    )
    .unwrap();
    assert!(
        read_component_store_state_from_root(&root)
            .unwrap()
            .pending_servicing
    );
}

#[cfg(windows)]
#[tokio::test]
async fn sweep_junction_lock_and_cancel_safety_invariants() {
    let td = TempDir::new("sweep_all");
    assert_eq!(
        scan_path_recursive(&td.join("missing")),
        DirStats::default()
    );
    assert_eq!(
        clean_path_contents(&td.join("missing")),
        CleanStats::default()
    );
    let empty = td.create_dir("empty");
    assert_eq!(clean_path_contents(&empty), CleanStats::default());

    let deep = td.write_file("work/l1/l2/l3/chunk.bin", [0xAAu8; 1024]);
    let zero = td.write_file("work/zero.tmp", b"");
    let sp = td.write_file("work/~DF1 (1) [b].tmp", [0u8; 500]);
    let work = td.join("work");
    assert_eq!(
        (
            scan_path_recursive(&work).files,
            scan_path_recursive(&work).bytes
        ),
        (3, 1524)
    );
    assert_eq!(clean_path_contents(&work).deleted_files, 3);
    assert!(!deep.exists() && !zero.exists() && !sp.exists());

    // Read-only nested + filtered sweep.
    let ro = td.write_file("ro/sub/f.tmp", [1u8; 128]);
    set_ro(&ro, true);
    assert_eq!(clean_path_contents(&td.join("ro")).deleted_files, 1);
    assert!(!td.join("ro/sub").exists());
    let keep = td.write_file("flt/k/keep.me", b"stay");
    td.write_file("flt/k/drop.tmp", b"gone1");
    td.write_file("flt/d/drop.tmp", b"gone22");
    assert_eq!(
        clean_filtered(&td.join("flt"), &|p| p
            .file_name()
            .is_some_and(|n| n == "keep.me"))
        .deleted_files,
        2
    );
    assert!(keep.exists() && td.join("flt/k").exists() && !td.join("flt/d").exists());

    // Child junction unlinked, root junction refused, log junction untouched, rename blocked while open.
    let target = TempDir::new("j_target");
    let sentinel = target.write_file("inner/keep.log", b"safe");
    let sub = td.create_dir("j_src/sub");
    let child_j = sub.join("link");
    mk_junction(&child_j, target.path());
    assert_eq!(clean_path_contents(&td.join("j_src")).deleted_files, 1);
    assert!(!child_j.exists() && !sub.exists() && sentinel.exists());

    let root_j = td.join("root_j");
    mk_junction(&root_j, target.path());
    assert_eq!(clean_path_contents(&root_j), CleanStats::default());
    assert_eq!(
        clean_path_contents(&root_j.join("inner")),
        CleanStats::default()
    );
    assert_eq!(clean_log_dir_files(&root_j), CleanStats::default());
    assert_eq!(
        clean_log_dir_files(&root_j.join("inner")),
        CleanStats::default()
    );
    assert!(sentinel.exists());
    let _ = std::fs::remove_dir(&root_j);

    let lj_dir = td.create_dir("lj");
    let local_log = td.write_file("lj/local.log", b"del");
    mk_junction(&lj_dir.join("linked"), target.path());
    assert_eq!(clean_log_dir_files(&lj_dir).deleted_files, 1);
    assert!(!local_log.exists() && sentinel.exists());
    let _ = std::fs::remove_dir(lj_dir.join("linked"));

    let rn = td.create_dir("rn");
    let h = super::safe_fs::open_dir_no_follow(&rn, true).unwrap();
    assert!(std::fs::rename(&rn, td.join("rn2")).is_err());
    drop(h);
    assert!(std::fs::rename(&rn, td.join("rn2")).is_ok());

    // Locked read-only file counts locked_bytes; unlocked sibling deleted.
    let lk_dir = td.create_dir("lk");
    let unlocked = td.write_file("lk/ok.txt", b"del");
    let locked = td.write_file("lk/lock.tmp", [9u8; 512]);
    set_ro(&locked, true);
    let hold = lock_excl(&locked);
    let ls = clean_path_contents(&lk_dir);
    assert_eq!(
        (ls.deleted_files, ls.skipped_locked, ls.locked_bytes),
        (1, 1, 512)
    );
    assert!(!unlocked.exists() && locked.exists());
    drop(hold);
    set_ro(&locked, false);

    // Junctions in place of CrashDumps / DirectX are ignored on scan and fix.
    let tdj = TempDir::new("j_swept");
    let doc = tdj.write_file("victim/keep.docx", b"");
    let sh = tdj.write_file("else/ShaderCache/keep.bin", b"");
    for f in [&doc, &sh] {
        File::options()
            .write(true)
            .open(f)
            .unwrap()
            .set_len(2 << 20)
            .unwrap();
    }
    let local = tdj.create_dir("AppData/Local/Microsoft");
    let (dumps, dx) = (tdj.join("AppData/Local/CrashDumps"), local.join("DirectX"));
    mk_junction(&dumps, &tdj.join("victim"));
    mk_junction(&dx, &tdj.join("else"));
    let mj = sandboxed_mb(
        &tdj,
        Arc::new(MockCommandRunner::with_default_success()),
        TEST_MB,
    );
    let ids: Vec<_> = mj
        .scan(None)
        .await
        .unwrap()
        .into_iter()
        .map(|i| i.id)
        .collect();
    assert!(
        !ids.iter()
            .any(|id| id == "sys_clean_error_reporting" || id == "sys_clean_shader_certs")
    );
    for id in ["sys_clean_error_reporting", "sys_clean_shader_certs"] {
        mj.fix(id, None).await.unwrap();
    }
    assert!(doc.exists() && sh.exists());
    let _ = std::fs::remove_dir(&dumps);
    let _ = std::fs::remove_dir(&dx);

    // Cancelled sweep stops before next file.
    let tdc = TempDir::new("cancel_sw");
    for n in 0..50 {
        tdc.write_file(format!("f{n:02}.tmp"), b"x");
    }
    let (tx1, rx1) = tokio::sync::oneshot::channel();
    let (tx2, rx2) = std::sync::mpsc::channel();
    let (tx3, rx3) = tokio::sync::oneshot::channel();
    let p = tdc.path().to_path_buf();
    let task = tokio::spawn(sweep_blocking(move || {
        let seen = std::cell::Cell::new(0);
        let first = std::cell::Cell::new(Some(tx1));
        let st = clean_filtered(&p, &|_| {
            seen.set(seen.get() + 1);
            if seen.get() == 10 {
                let _ = first.take().unwrap().send(());
                let _ = rx2.recv();
            }
            false
        });
        let _ = tx3.send(st);
    }));
    rx1.await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    tx2.send(()).unwrap();
    assert_eq!(rx3.await.unwrap().deleted_files, 10);
    let p2 = tdc.path().to_path_buf();
    assert_eq!(
        sweep_blocking(move || clean_path_contents(&p2))
            .await
            .unwrap()
            .deleted_files,
        40
    );
}

#[tokio::test]
async fn logs_temp_age_and_path_discovery() {
    let td = TempDir::new("logs_disc");
    assert_eq!(scan_log_dir_files(&td.join("missing")), DirStats::default());
    let del = [
        td.write_file("p/UPPER.LOG", [0u8; 100]),
        td.write_file("c/Mixed.Cab", [0u8; 200]),
        td.write_file("d/BACKUP.BAK", [0u8; 300]),
        td.write_file("t/Trace.ETL", [0u8; 400]),
        td.write_file("l/währung_€.log", [0u8; 500]),
        td.write_file("l/диагностика.txt", [0u8; 600]),
    ];
    let keep = [
        td.write_file("p/unattend.xml", b"x"),
        td.write_file("p/setup.ini", b"x"),
        td.write_file("l/app.dll", b"x"),
        td.write_file("s/CbsPersist_1.log", b"x"),
    ];
    assert_eq!(
        (
            scan_log_dir_files(td.path()).files,
            scan_log_dir_files(td.path()).bytes
        ),
        (6, 2100)
    );
    assert_eq!(clean_log_dir_files(td.path()).deleted_files, 6);
    assert!(del.iter().all(|p| !p.exists()) && keep.iter().all(|p| p.exists()));

    let tc = TempDir::new("cbs_keep");
    let active = tc.write_file("Windows/Logs/CBS/dism.log", [0u8; 4096]);
    let _held = lock_excl(&active);
    let live = tc.write_file("Windows/Logs/CBS/CBS.log", payload());
    let pers = tc.write_file("Windows/Logs/CBS/CbsPersist_2026.log", payload());
    let arch = tc.write_file("Windows/Logs/CBS/CbsPersist_2026.cab", [0u8; 2048]);
    let m = sandboxed_mb(&tc, Arc::new(MockCommandRunner::new()), 1);
    assert!(
        m.scan(None)
            .await
            .unwrap()
            .iter()
            .all(|i| i.id != "sys_clean_setup_logs")
    );
    m.fix("sys_clean_setup_logs", None).await.unwrap();
    assert!(active.exists() && live.exists() && pers.exists() && !arch.exists());

    const DAY: Duration = Duration::from_secs(86_400);
    let tt = TempDir::new("temp_age");
    let old = tt.write_file("old.tmp", [0u8; 100]);
    let fresh = tt.write_file("fresh.tmp", [0u8; 3000]);
    let unpk = tt.write_file("unpk.bin", [0u8; 5000]);
    written_ago(&old, 3 * DAY, 2 * DAY);
    written_ago(&unpk, Duration::from_secs(60), 700 * DAY);
    assert_eq!(
        (
            scan_temp_dir(tt.path(), TEMP_FILE_MIN_AGE).files,
            scan_temp_dir(tt.path(), TEMP_FILE_MIN_AGE).bytes
        ),
        (1, 100)
    );
    assert_eq!(
        clean_temp_dir(tt.path(), TEMP_FILE_MIN_AGE).deleted_files,
        1
    );
    assert!(!old.exists() && fresh.exists() && unpk.exists());
    assert_eq!(clean_temp_dir(tt.path(), Duration::ZERO).deleted_files, 2);
    assert_eq!(
        CleanerPaths::default().temp_min_age,
        Duration::from_secs(86_400)
    );

    let tb = TempDir::new("disc");
    let (l, r, p, u, w) = (
        tb.join("Local"),
        tb.join("Roaming"),
        tb.join("PD"),
        tb.join("U"),
        tb.join("W"),
    );
    assert!(discover_browser_cache_dirs(&l, &r).is_empty());
    for rel in [
        "Local/Google/Chrome/User Data/Default/Cache/d0",
        "Local/Google/Chrome/User Data/Profile 1/Code Cache/js/e",
        "Local/Google/Chrome/User Data/Crashpad/reports/c1",
        "Local/Google/Chrome/User Data/Local State",
        "Local/Microsoft/Edge/User Data/Default/Cache/d1",
        "Local/BraveSoftware/Brave-Browser/User Data/Default/Cache/d2",
        "Local/Opera Software/Opera Stable/Cache/d3",
        "Local/Opera Software/Opera GX Stable/Code Cache/js/e",
        "Roaming/Opera Software/Opera Stable/Cache/d4",
        "Local/Mozilla/Firefox/Profiles/a.default/cache2/entries/1",
        "Roaming/Mozilla/Firefox/Profiles/b.dev/cache2/entries/2",
    ] {
        tb.write_file(rel, b"x");
    }
    let bdirs = discover_browser_cache_dirs(&l, &r);
    assert!(
        bdirs
            .iter()
            .all(|d| !d.to_string_lossy().contains("Crashpad")
                && !d.to_string_lossy().contains("Local State"))
    );
    assert_eq!(
        bdirs
            .iter()
            .map(|d| scan_path_recursive(d).files)
            .sum::<usize>(),
        9
    );
    tb.write_file("Local/CrashDumps/app.dmp", b"1");
    tb.write_file("PD/Microsoft/Windows/WER/ReportArchive/r1.wer", b"2");
    assert_eq!(
        (
            discover_wer_and_dump_dirs(&l, &p).len(),
            discover_shader_and_cert_dirs(&l, &u).len()
        ),
        (9, 4)
    );
    assert_eq!(
        (
            discover_system_temp_dirs(&w).len(),
            discover_delivery_optimization_dirs(&w).len()
        ),
        (2, 2)
    );
}

#[tokio::test]
async fn thresholds_recycle_bin_fixes_and_path_isolation() {
    let mb500 = 500 * 1024 * 1024;
    for (b, th, exp) in [
        (0, 0, false),
        (1, 0, true),
        (mb500, mb500, false),
        (mb500 + 1, mb500, true),
    ] {
        assert_eq!(worth_reporting(DirStats { bytes: b, files: 1 }, th), exp);
    }
    let td = TempDir::new("thresh");
    let targets = [
        (
            "Windows/SoftwareDistribution/DeliveryOptimization/f.dat",
            "sys_clean_delivery_optimization",
        ),
        (
            "AppData/Local/Google/Chrome/User Data/Default/Cache/f1",
            "sys_clean_browser_cache",
        ),
        ("Windows/Panther/setupact.log", "sys_clean_setup_logs"),
        (
            "AppData/Local/CrashDumps/app.dmp",
            "sys_clean_error_reporting",
        ),
        (
            "AppData/Local/D3DSCache/shader.bin",
            "sys_clean_shader_certs",
        ),
        ("$Recycle.Bin/S-1-5-21/$RITEM.bin", "sys_clean_recycle_bin"),
        ("Windows/SystemTemp/svc.tmp", "sys_clean_system_temp"),
    ];
    let set_len = |n: u64| {
        for (rel, _) in targets {
            let f = td.write_file(rel, b"");
            File::options()
                .write(true)
                .open(&f)
                .unwrap()
                .set_len(n)
                .unwrap();
        }
    };
    set_len(12 << 20);
    assert!(
        sandboxed(&td, Arc::new(MockCommandRunner::new()))
            .scan(None)
            .await
            .unwrap()
            .is_empty()
    );
    set_len(TEST_BYTES);
    assert!(
        sandboxed_mb(&td, Arc::new(MockCommandRunner::new()), TEST_MB)
            .scan(None)
            .await
            .unwrap()
            .is_empty()
    );
    set_len(TEST_BYTES + 1);
    let above = sandboxed_mb(&td, Arc::new(MockCommandRunner::new()), TEST_MB)
        .scan(None)
        .await
        .unwrap();
    for (_, id) in targets {
        assert!(above.iter().any(|i| i.id == id), "{id}");
    }
    let bin = above
        .iter()
        .find(|i| i.id == "sys_clean_recycle_bin")
        .unwrap();
    assert_eq!(bin.risk_score, RiskScore::Medium);
    assert!(bin.deletes_files && !bin.is_selected);
    assert!(
        sandboxed_mb(&td, Arc::new(MockCommandRunner::new()), 2)
            .scan(None)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        sandboxed_mb(&td, Arc::new(MockCommandRunner::new()), u64::MAX)
            .scan(None)
            .await
            .unwrap()
            .is_empty()
    );

    // Recycle bin parsing, stub filtering, and fix contracts.
    let rep = RecycleBinReport::parse("DRIVE C OK\nDRIVE D ERR denied\nDRIVE E ERR");
    assert_eq!(
        rep.drives,
        vec![
            ("C".into(), Ok(())),
            ("D".into(), Err("denied".into())),
            ("E".into(), Err("no reason reported".into()))
        ]
    );
    assert!(RecycleBinReport::parse("DRIVE C").drives.is_empty());
    assert!(
        RecycleBinReport::parse("DRIVE C ERR locked")
            .into_result(CleanStats::default(), false, true, || "x".into())
            .is_err()
    );
    let swept = CleanStats {
        freed_bytes: 100,
        deleted_files: 2,
        skipped_locked: 0,
        locked_bytes: 0,
    };
    assert!(
        RecycleBinReport::parse("DRIVE C ERR x")
            .into_result(swept, false, true, || "x".into())
            .is_ok()
    );

    let tb = TempDir::new("rbin");
    let stub = tb.write_file("$Recycle.Bin/S-1-5-21/desktop.ini", [1u8; 129]);
    assert_eq!(
        clean_recycle_bin_contents(&tb.join("$Recycle.Bin")).deleted_files,
        0
    );
    assert!(stub.exists());
    tb.write_file("$Recycle.Bin/S-1-5-21/$RF/a.txt", [1u8; 1000]);
    tb.write_file("$Recycle.Bin/S-1-5-21/$IF", [2u8; 544]);
    tb.write_file("$Recycle.Bin/S-1-5-21/$IORPHAN", [3u8; 544]);
    let rs = scan_recycle_bin_contents(&tb.join("$Recycle.Bin"));
    assert_eq!((rs.files, rs.bytes), (1, 1000 + 544 + 544));

    let rm = MockCommandRunner::new();
    rm.add_response(
        "Clear-RecycleBin",
        CmdOutput::ok("DRIVE C OK\r\nDRIVE D ERR miss\r\n"),
    );
    let pmsg = sandboxed(&tb, Arc::new(rm.clone()))
        .fix("sys_clean_recycle_bin", None)
        .await
        .unwrap();
    assert!(pmsg.contains("C:") && pmsg.contains("D:"));
    assert!(
        rm.executed()
            .iter()
            .any(|c| c.contains("Get-Volume -ErrorAction Stop"))
    );
    for out in [CmdOutput::failed(1, ""), CmdOutput::failed(1, "denied")] {
        let m = MockCommandRunner::new();
        m.add_response("Clear-RecycleBin", out);
        assert!(
            sandboxed(&tb, Arc::new(m))
                .fix("sys_clean_recycle_bin", None)
                .await
                .is_err()
        );
    }
    #[cfg(windows)]
    {
        let tl = TempDir::new("rbin_lk");
        let _h = lock_excl(&tl.write_file("$Recycle.Bin/S-1-5-21/$R1.bin", [7u8; 64]));
        let m = MockCommandRunner::new();
        m.add_response("Clear-RecycleBin", CmdOutput::ok(""));
        assert!(
            sandboxed(&tl, Arc::new(m))
                .fix("sys_clean_recycle_bin", None)
                .await
                .is_err()
        );
    }

    // Delivery Optimization + standard sweep fixes + cleanup_result + CleanerPaths isolation.
    let tw = TempDir::new("wudo");
    let frag = tw.write_file(
        "Windows/SoftwareDistribution/DeliveryOptimization/f.dat",
        [7u8; 64],
    );
    let wm = MockCommandRunner::new();
    wm.add_response("Delete-DeliveryOptimizationCache", CmdOutput::ok(""));
    sandboxed(&tw, Arc::new(wm.clone()))
        .fix("sys_clean_delivery_optimization", None)
        .await
        .unwrap();
    assert!(
        wm.executed()
            .iter()
            .any(|c| c.contains("Delete-DeliveryOptimizationCache -Force -ErrorAction Stop"))
    );
    assert!(!frag.exists());

    for id in [
        "sys_clean_browser_cache",
        "sys_clean_setup_logs",
        "sys_clean_error_reporting",
        "sys_clean_shader_certs",
        "sys_clean_system_temp",
    ] {
        assert!(
            sandboxed(&tw, Arc::new(MockCommandRunner::new()))
                .fix(id, None)
                .await
                .is_ok()
        );
    }
    assert!(
        sandboxed(&tw, Arc::new(MockCommandRunner::new()))
            .fix("sys_clean_unknown", None)
            .await
            .is_err()
    );

    for (st, ok) in [
        (
            CleanStats {
                skipped_locked: 12,
                locked_bytes: 5_000_000,
                ..CleanStats::default()
            },
            false,
        ),
        (
            CleanStats {
                skipped_locked: 1,
                locked_bytes: 1,
                ..CleanStats::default()
            },
            false,
        ),
        (
            CleanStats {
                skipped_locked: 1,
                locked_bytes: 0,
                ..CleanStats::default()
            },
            true,
        ),
        (CleanStats::default(), true),
    ] {
        assert_eq!(cleanup_result("T", st).is_ok(), ok);
    }

    let base = Path::new(r"C:\sandbox");
    let rooted = CleanerPaths::rooted_at(base);
    assert!(
        rooted.sys_root.starts_with(base) && rooted.data_dir.is_some_and(|p| p.starts_with(base))
    );
    assert_eq!(
        (
            CleanerPaths::default().data_dir,
            CleanerPaths::default().winsxs_cache
        ),
        (None, WinSxSCachePolicy::Disabled)
    );
    let inert = CleanerPaths::inert();
    assert!(
        discover_browser_cache_dirs(&inert.local_app_data, &inert.app_data).is_empty()
            && inert.recycle_bins.is_empty()
    );
}
