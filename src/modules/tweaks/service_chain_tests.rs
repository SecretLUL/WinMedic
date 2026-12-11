use super::test_support::*;
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;
use crate::utils::service::test_support::sc_query_list;

const HVSERVICE: &str = r"ROOT\HVSERVICE\0000";

fn device(problem: u32, instance_id: &str, service: &str) -> PnpDevice {
    PnpDevice {
        problem,
        class: "System".to_string(),
        instance_id: instance_id.to_string(),
        name: String::new(),
        service: service.to_string(),
        driver: String::new(),
    }
}

/// The development PC's devices with a problem, the Microsoft
/// Hypervisor Service reporting `hvservice`.
fn devices(hvservice: u32) -> Vec<PnpDevice> {
    vec![
        device(22, r"ACPI\PNP0103\2&DABA3FF&0", ""),
        device(hvservice, HVSERVICE, "hvservice"),
        device(22, r"ROOT\NDISVIRTUALBUS\0000", "NdisVirtualBus"),
        device(28, r"ACPI\AMDI0204\2&DABA3FF&0", ""),
    ]
}

#[tokio::test]
async fn the_container_manager_waits_for_a_disabled_device() {
    let chains = failing_chains(&dev_pc_services(31), &devices(22))
        .await
        .unwrap();
    assert_eq!(chains.len(), 1, "{chains:?}");
    let chain = &chains[0];
    let names: Vec<&str> = chain.services.iter().map(|l| l.name.as_str()).collect();
    assert_eq!(names, ["CmService", "HvHost"]);
    assert_eq!(chain.driver, "hvservice");
    assert_eq!(chain.device.instance_id, HVSERVICE);
    assert_eq!(
        chain.sentence("Microsoft Hypervisor Service"),
        "Container-Manager-Dienst (CmService) cannot start: HV-Hostdienst (HvHost) failed (exit code 31) because the device 'Microsoft Hypervisor Service' is disabled."
    );
}

/// While the services were grouped, HvHost failed with 298 instead:
/// the same chain.
#[tokio::test]
async fn the_chain_holds_whatever_error_the_service_reports() {
    let chains = failing_chains(&dev_pc_services(298), &devices(22))
        .await
        .unwrap();
    assert_eq!(chains.len(), 1, "{chains:?}");
    assert!(
        chains[0]
            .sentence("x")
            .contains("HV-Hostdienst (HvHost) failed (exit code 298)")
    );
}

#[tokio::test]
async fn a_device_that_works_explains_nothing() {
    let chains = failing_chains(&dev_pc_services(31), &devices(0))
        .await
        .unwrap();
    assert!(chains.is_empty(), "{chains:?}");
}

/// Without a device with a problem nothing is asked at all.
#[tokio::test]
async fn a_pc_whose_devices_work_is_not_asked_about_its_services() {
    let mock = MockCommandRunner::new();
    let healthy = vec![device(0, HVSERVICE, "hvservice")];
    assert_eq!(failing_chains(&mock, &healthy).await, Ok(Vec::new()));
    assert!(mock.executed().is_empty());
}

/// Services that never started or stopped without an error are no
/// starting point, and a running HvHost ends the chain.
#[tokio::test]
async fn only_services_that_stopped_with_an_error_are_followed() {
    for (cm, hv) in [
        ((1, 1077), (1, 1077)),
        ((1, 0), (1, 0)),
        ((1, 1068), (4, 0)),
    ] {
        let mock = listing(&[
            ("CmService", "Container-Manager-Dienst", cm.0, cm.1),
            ("HvHost", "HV-Hostdienst", hv.0, hv.1),
        ]);
        let chains = failing_chains(&mock, &devices(22)).await.unwrap();
        assert!(chains.is_empty(), "{cm:?} {hv:?}: {chains:?}");
    }
}

/// A dependency that is not installed, one `sc` may not read, and two
/// services that depend on each other end the search quietly.
#[tokio::test]
async fn missing_services_refusals_and_cycles_end_the_search() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "query type= service",
        CmdOutput::ok(sc_query_list(&[
            ("LoopA", "Loop A", 1, 1068),
            ("LoopB", "Loop B", 1, 1068),
        ])),
    );
    mock.add_response(
        "qc LoopA",
        depends_on("LoopA", &["LoopB", "gone", "refused"]),
    );
    mock.add_response("qc LoopB", depends_on("LoopB", &["LoopA"]));
    mock.add_response(
        "qc gone",
        CmdOutput::with_output(1060, decode_output(QC_MISSING), ""),
    );
    // `qc refused` has no answer: the runner fails.
    let chains = failing_chains(&mock, &devices(22)).await.unwrap();
    assert!(chains.is_empty(), "{chains:?}");
    let mut asked: Vec<String> = mock
        .executed()
        .into_iter()
        .filter(|c| c.contains(" qc "))
        .collect();
    asked.sort();
    assert_eq!(
        asked,
        [
            "sc.exe qc LoopA",
            "sc.exe qc LoopB",
            "sc.exe qc gone",
            "sc.exe qc refused"
        ],
        "each service is asked once"
    );
}

/// Ten services each waiting for the next, the last for the driver of
/// the disabled device: the search goes `MAX_DEPTH` services deep.
#[tokio::test]
async fn the_search_depth_is_limited() {
    let names: Vec<String> = (0..10).map(|i| format!("Step{i}")).collect();
    let list: Vec<(&str, &str, u32, u32)> = names
        .iter()
        .map(|name| (name.as_str(), name.as_str(), 1, 1068))
        .collect();
    let mock = MockCommandRunner::new();
    mock.add_response("query type= service", CmdOutput::ok(sc_query_list(&list)));
    for (i, name) in names.iter().enumerate() {
        let next = names.get(i + 1).map_or("hvservice", String::as_str);
        mock.add_response(format!("qc {name}"), depends_on(name, &[next]));
    }
    mock.add_response("qc hvservice", CmdOutput::ok(decode_output(QC_HVSERVICE)));
    let chains = failing_chains(&mock, &devices(22)).await.unwrap();
    let heads: Vec<&str> = chains.iter().map(|c| c.head().name.as_str()).collect();
    // Step9 depends on the driver; Step4 is six services above it.
    assert_eq!(heads, ["Step4"], "{chains:?}");
    assert_eq!(chains[0].services.len(), MAX_DEPTH);
}

#[tokio::test]
async fn a_refused_service_list_is_an_error() {
    let mock = MockCommandRunner::new();
    mock.add_response("query type= service", CmdOutput::failed(5, "FEHLER"));
    assert!(failing_chains(&mock, &devices(22)).await.is_err());
}

/// #141, as captured in Windows Sandbox: W32Time depends on the driver
/// cdfs, which is switched off, and stopped with 1068 when it was asked
/// to start.
#[tokio::test]
async fn a_service_waits_for_a_driver_that_is_switched_off() {
    // What Windows left on the service after the failed start.
    let after = service::parse_status_list(&decode_output(QUERY_WAITS_FOR_DRIVER));
    assert_eq!(after.len(), 1);
    assert_eq!(
        (after[0].state, after[0].exit_code),
        (SERVICE_STOPPED, ERROR_SERVICE_DEPENDENCY_FAIL)
    );
    let driver = service::parse_config(&qc_driver_off()).unwrap();
    assert!(driver.is_driver());
    assert_eq!(driver.start_type, Some(SERVICE_DISABLED));
    // Its dependency is a group, `+SCSI CDROM Class`: no service.
    assert!(driver.dependencies.is_empty());

    let mock = waits_for_a_switched_off_driver();
    let found = failing(&mock, &[]).await.unwrap();
    assert!(found.chains.is_empty());
    assert_eq!(found.drivers_off.len(), 1, "{found:?}");
    let off = &found.drivers_off[0];
    assert_eq!(off.head().name, "W32Time");
    assert_eq!(off.driver, "cdfs");
    assert_eq!(
        off.sentence(),
        "Windows-Zeitgeber (W32Time) cannot start because the driver 'CD/DVD File System Reader (cdfs)' is switched off."
    );
    assert_eq!(
        off.details(),
        "Service chain: W32Time (exit code 1068) -> driver cdfs (START_TYPE 4, switched off; not loaded)"
    );
    // The chains to devices are unchanged by it.
    assert!(
        failing_chains(&mock, &devices(22))
            .await
            .unwrap()
            .is_empty()
    );
}

/// Windows ships drivers switched off, so that alone ends no chain: the
/// service has to have failed with 1068, and the driver has to be
/// switched off and not loaded.
#[tokio::test]
async fn a_switched_off_driver_alone_explains_nothing() {
    let on_demand = qc_driver_off().replace("4   DISABLED", "3   DEMAND_START");
    assert_eq!(
        service::parse_config(&on_demand).unwrap().start_type,
        Some(3)
    );
    let loaded = query_driver_off().replace("1  STOPPED", "4  RUNNING");
    assert_eq!(service::parse_state(&loaded), Some(SERVICE_RUNNING));
    for (why, mock) in [
        (
            "never asked to start, as captured before the start: 1077",
            waits_for_driver(1077, qc_driver_off(), query_driver_off()),
        ),
        (
            "stopped with another error",
            waits_for_driver(31, qc_driver_off(), query_driver_off()),
        ),
        (
            "the driver starts on demand",
            waits_for_driver(1068, on_demand, query_driver_off()),
        ),
        (
            "the driver is loaded, switched off only for the next start",
            waits_for_driver(1068, qc_driver_off(), loaded),
        ),
        (
            "sc does not answer for the driver",
            waits_for_driver(1068, qc_driver_off(), String::new()),
        ),
    ] {
        let found = failing(&mock, &[]).await.unwrap();
        assert_eq!(found, Failing::default(), "{why}");
    }
}

/// A device of the driver that reports a problem is the cause, and has
/// the chain; the driver's start type is not blamed next to it.
#[tokio::test]
async fn a_device_with_a_problem_comes_before_the_switched_off_driver() {
    let cd = vec![device(22, r"SCSI\CDROM\1", "cdfs")];
    let found = failing(&waits_for_a_switched_off_driver(), &cd)
        .await
        .unwrap();
    assert!(found.drivers_off.is_empty(), "{found:?}");
    assert_eq!(found.chains.len(), 1);
    assert_eq!(found.chains[0].driver, "cdfs");
}

/// Two services above the driver: one chain, from the top.
#[tokio::test]
async fn a_longer_chain_to_a_switched_off_driver_stands_for_its_end() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "query type= service",
        CmdOutput::ok(sc_query_list(&[
            ("Above", "Above", 1, 1068),
            ("W32Time", "Windows-Zeitgeber", 1, 1068),
        ])),
    );
    mock.add_response("qc Above", depends_on("Above", &["W32Time"]));
    let below = waits_for_a_switched_off_driver();
    for command in ["qc W32Time", "qc cdfs", "query cdfs"] {
        let args: Vec<&str> = command.split(' ').collect();
        let out = below
            .run("sc.exe", &args, Duration::from_secs(1))
            .await
            .unwrap();
        mock.add_response(command, out);
    }
    let found = failing(&mock, &[]).await.unwrap();
    assert_eq!(found.drivers_off.len(), 1, "{found:?}");
    let names: Vec<&str> = found.drivers_off[0]
        .services
        .iter()
        .map(|l| l.name.as_str())
        .collect();
    assert_eq!(names, ["Above", "W32Time"]);
}

/// Two independent services sharing one switched-off driver only run `sc query`
/// once for that driver, and `chains_from_service` skips the driver query.
#[tokio::test]
async fn shared_switched_off_driver_is_queried_once_and_skipped_in_chains_from_service() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "query type= service",
        CmdOutput::ok(sc_query_list(&[
            ("SvcA", "Svc A", 1, 1068),
            ("SvcB", "Svc B", 1, 1068),
        ])),
    );
    mock.add_response("qc SvcA", depends_on("SvcA", &["cdfs"]));
    mock.add_response("qc SvcB", depends_on("SvcB", &["cdfs"]));
    mock.add_response("qc cdfs", CmdOutput::ok(qc_driver_off()));
    mock.add_response("query cdfs", CmdOutput::ok(query_driver_off()));

    let found = failing(&mock, &[]).await.unwrap();
    assert_eq!(found.drivers_off.len(), 2);
    let query_count = mock
        .executed()
        .iter()
        .filter(|cmd| cmd.as_str() == "sc.exe query cdfs")
        .count();
    assert_eq!(query_count, 1, "driver stopped state should be cached");

    let mock2 = MockCommandRunner::new();
    mock2.add_response(
        "query type= service",
        CmdOutput::ok(sc_query_list(&[("SvcA", "Svc A", 1, 1068)])),
    );
    mock2.add_response("qc SvcA", depends_on("SvcA", &["cdfs"]));
    mock2.add_response("qc cdfs", CmdOutput::ok(qc_driver_off()));
    let chains = chains_from_service(&mock2, &[], "SvcA").await.unwrap();
    assert!(chains.is_empty());
    assert!(
        !mock2
            .executed()
            .iter()
            .any(|cmd| cmd == "sc.exe query cdfs"),
        "chains_from_service must not compute unused drivers_off"
    );
}

/// Non-adjacent duplicates are deduplicated cleanly after sorting.
#[test]
fn non_adjacent_duplicate_chains_are_deduplicated() {
    let link_a = Link {
        name: "SvcA".into(),
        display_name: "Svc A".into(),
        exit_code: 1068,
    };
    let link_b = Link {
        name: "SvcB".into(),
        display_name: "Svc B".into(),
        exit_code: 1068,
    };
    let dev = device(22, HVSERVICE, "hvservice");
    let c1 = Chain {
        services: vec![link_a.clone()],
        driver: "hvservice".into(),
        device: dev.clone(),
    };
    let c2 = Chain {
        services: vec![link_b.clone()],
        driver: "hvservice".into(),
        device: dev,
    };
    let deduped = without_tails(vec![c1.clone(), c2.clone(), c1]);
    assert_eq!(deduped.len(), 2);

    let d1 = DriverOff {
        services: vec![link_a],
        driver: "cdfs".into(),
        display_name: "CDFS".into(),
    };
    let d2 = DriverOff {
        services: vec![link_b],
        driver: "cdfs".into(),
        display_name: "CDFS".into(),
    };
    let deduped_drivers = without_driver_tails(vec![d1.clone(), d2, d1]);
    assert_eq!(deduped_drivers.len(), 2);
}

/// What an installer waits for: the chains from that service, whatever
/// its own exit code says.
#[tokio::test]
async fn the_chain_from_a_service_something_waits_for() {
    let chains = chains_from_service(&dev_pc_services(31), &devices(22), "cmservice")
        .await
        .unwrap();
    assert_eq!(chains.len(), 1, "{chains:?}");
    assert_eq!(chains[0].head().name, "CmService");

    let running = listing(&[("CmService", "Container-Manager-Dienst", 4, 0)]);
    for name in ["CmService", "NoSuchService"] {
        let none = chains_from_service(&running, &devices(22), name)
            .await
            .unwrap();
        assert!(none.is_empty(), "{name}");
    }
}
