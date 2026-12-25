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

fn devices(hvservice: u32) -> Vec<PnpDevice> {
    vec![
        device(22, r"ACPI\PNP0103\2&DABA3FF&0", ""),
        device(hvservice, HVSERVICE, "hvservice"),
        device(22, r"ROOT\NDISVIRTUALBUS\0000", "NdisVirtualBus"),
        device(28, r"ACPI\AMDI0204\2&DABA3FF&0", ""),
    ]
}

fn chain_names(chain: &[Link]) -> Vec<&str> {
    chain.iter().map(|l| l.name.as_str()).collect()
}

#[tokio::test]
async fn disabled_device_chains_follow_only_errored_services() {
    for exit in [31, 298] {
        let chains = failing_chains(&dev_pc_services(exit), &devices(22))
            .await
            .unwrap();
        assert_eq!(chains.len(), 1, "exit={exit}");
        assert_eq!(chain_names(&chains[0].services), ["CmService", "HvHost"]);
        assert_eq!(
            (
                chains[0].driver.as_str(),
                chains[0].device.instance_id.as_str()
            ),
            ("hvservice", HVSERVICE)
        );
        assert!(
            chains[0]
                .sentence("x")
                .contains(&format!("exit code {exit}"))
        );
    }

    assert!(
        failing_chains(&dev_pc_services(31), &devices(0))
            .await
            .unwrap()
            .is_empty()
    );

    let healthy_mock = MockCommandRunner::new();
    assert_eq!(
        failing_chains(&healthy_mock, &[device(0, HVSERVICE, "hvservice")]).await,
        Ok(Vec::new())
    );
    assert!(healthy_mock.executed().is_empty());

    for (cm, hv) in [
        ((1, 1077), (1, 1077)),
        ((1, 0), (1, 0)),
        ((1, 1068), (4, 0)),
    ] {
        let mock = listing(&[
            ("CmService", "CM", cm.0, cm.1),
            ("HvHost", "HV", hv.0, hv.1),
        ]);
        assert!(
            failing_chains(&mock, &devices(22))
                .await
                .unwrap()
                .is_empty(),
            "{cm:?} {hv:?}"
        );
    }

    let refused = MockCommandRunner::new();
    refused.add_response("query type= service", CmdOutput::failed(5, "FEHLER"));
    assert!(failing_chains(&refused, &devices(22)).await.is_err());
}

#[tokio::test]
async fn cycles_missing_refusals_and_depth_limit_bound_search() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "query type= service",
        CmdOutput::ok(sc_query_list(&[
            ("LoopA", "A", 1, 1068),
            ("LoopB", "B", 1, 1068),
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
    assert!(
        failing_chains(&mock, &devices(22))
            .await
            .unwrap()
            .is_empty()
    );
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
        ]
    );

    let names: Vec<String> = (0..10).map(|i| format!("Step{i}")).collect();
    let list: Vec<(&str, &str, u32, u32)> = names
        .iter()
        .map(|n| (n.as_str(), n.as_str(), 1, 1068))
        .collect();
    let deep = MockCommandRunner::new();
    deep.add_response("query type= service", CmdOutput::ok(sc_query_list(&list)));
    for (i, name) in names.iter().enumerate() {
        let next = names.get(i + 1).map_or("hvservice", String::as_str);
        deep.add_response(format!("qc {name}"), depends_on(name, &[next]));
    }
    deep.add_response("qc hvservice", CmdOutput::ok(decode_output(QC_HVSERVICE)));
    let chains = failing_chains(&deep, &devices(22)).await.unwrap();
    assert_eq!(chains.len(), 1);
    assert_eq!(chains[0].head().name, "Step4");
    assert_eq!(chains[0].services.len(), MAX_DEPTH);
}

#[tokio::test]
async fn switched_off_driver_rules_and_caching() {
    let after = service::parse_status_list(&decode_output(QUERY_WAITS_FOR_DRIVER));
    assert_eq!(
        (after.len(), after[0].state, after[0].exit_code),
        (1, SERVICE_STOPPED, ERROR_SERVICE_DEPENDENCY_FAIL)
    );
    let drv = service::parse_config(&qc_driver_off()).unwrap();
    assert!(
        drv.is_driver() && drv.start_type == Some(SERVICE_DISABLED) && drv.dependencies.is_empty()
    );

    let mock = waits_for_a_switched_off_driver();
    let found = failing(&mock, &[]).await.unwrap();
    assert!(found.chains.is_empty() && found.drivers_off.len() == 1);
    assert_eq!(
        (
            found.drivers_off[0].head().name.as_str(),
            found.drivers_off[0].driver.as_str()
        ),
        ("W32Time", "cdfs")
    );
    assert!(
        failing_chains(&mock, &devices(22))
            .await
            .unwrap()
            .is_empty()
    );

    // A problem device on the same driver supersedes drivers_off.
    let with_cd = failing(
        &waits_for_a_switched_off_driver(),
        &[device(22, r"SCSI\CDROM\1", "cdfs")],
    )
    .await
    .unwrap();
    assert!(
        with_cd.drivers_off.is_empty()
            && with_cd.chains.len() == 1
            && with_cd.chains[0].driver == "cdfs"
    );

    let on_demand = qc_driver_off().replace("4   DISABLED", "3   DEMAND_START");
    let loaded = query_driver_off().replace("1  STOPPED", "4  RUNNING");
    for (why, m) in [
        (
            "exit_1077",
            waits_for_driver(1077, qc_driver_off(), query_driver_off()),
        ),
        (
            "exit_31",
            waits_for_driver(31, qc_driver_off(), query_driver_off()),
        ),
        (
            "on_demand",
            waits_for_driver(1068, on_demand, query_driver_off()),
        ),
        ("loaded", waits_for_driver(1068, qc_driver_off(), loaded)),
        (
            "empty_query",
            waits_for_driver(1068, qc_driver_off(), String::new()),
        ),
    ] {
        assert_eq!(failing(&m, &[]).await.unwrap(), Failing::default(), "{why}");
    }

    // Two services above one disabled driver cache `sc query cdfs` to a single call;
    // `chains_from_service` skips that query altogether.
    let shared = MockCommandRunner::new();
    shared.add_response(
        "query type= service",
        CmdOutput::ok(sc_query_list(&[
            ("SvcA", "A", 1, 1068),
            ("SvcB", "B", 1, 1068),
        ])),
    );
    shared.add_response("qc SvcA", depends_on("SvcA", &["cdfs"]));
    shared.add_response("qc SvcB", depends_on("SvcB", &["cdfs"]));
    shared.add_response("qc cdfs", CmdOutput::ok(qc_driver_off()));
    shared.add_response("query cdfs", CmdOutput::ok(query_driver_off()));
    assert_eq!(failing(&shared, &[]).await.unwrap().drivers_off.len(), 2);
    assert_eq!(
        shared
            .executed()
            .iter()
            .filter(|c| c.as_str() == "sc.exe query cdfs")
            .count(),
        1
    );

    let skip_q = MockCommandRunner::new();
    skip_q.add_response(
        "query type= service",
        CmdOutput::ok(sc_query_list(&[("SvcA", "A", 1, 1068)])),
    );
    skip_q.add_response("qc SvcA", depends_on("SvcA", &["cdfs"]));
    skip_q.add_response("qc cdfs", CmdOutput::ok(qc_driver_off()));
    assert!(
        chains_from_service(&skip_q, &[], "SvcA")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(!skip_q.executed().iter().any(|c| c == "sc.exe query cdfs"));

    // Multi-hop chain reports from top.
    let tall = MockCommandRunner::new();
    tall.add_response(
        "query type= service",
        CmdOutput::ok(sc_query_list(&[
            ("Above", "Above", 1, 1068),
            ("W32Time", "W32Time", 1, 1068),
        ])),
    );
    tall.add_response("qc Above", depends_on("Above", &["W32Time"]));
    let below = waits_for_a_switched_off_driver();
    for cmd in ["qc W32Time", "qc cdfs", "query cdfs"] {
        let args: Vec<&str> = cmd.split(' ').collect();
        tall.add_response(
            cmd,
            below
                .run("sc.exe", &args, Duration::from_secs(1))
                .await
                .unwrap(),
        );
    }
    let tall_found = failing(&tall, &[]).await.unwrap();
    assert_eq!(
        chain_names(&tall_found.drivers_off[0].services),
        ["Above", "W32Time"]
    );
}

#[tokio::test]
async fn deduplication_and_chains_from_service() {
    let a = Link {
        name: "SvcA".into(),
        display_name: "A".into(),
        exit_code: 1068,
    };
    let b = Link {
        name: "SvcB".into(),
        display_name: "B".into(),
        exit_code: 1068,
    };
    let dev = device(22, HVSERVICE, "hvservice");
    let c1 = Chain {
        services: vec![a.clone()],
        driver: "hvservice".into(),
        device: dev.clone(),
    };
    let c2 = Chain {
        services: vec![b.clone()],
        driver: "hvservice".into(),
        device: dev,
    };
    assert_eq!(without_tails(vec![c1.clone(), c2, c1]).len(), 2);

    let d1 = DriverOff {
        services: vec![a],
        driver: "cdfs".into(),
        display_name: "CDFS".into(),
    };
    let d2 = DriverOff {
        services: vec![b],
        driver: "cdfs".into(),
        display_name: "CDFS".into(),
    };
    assert_eq!(without_driver_tails(vec![d1.clone(), d2, d1]).len(), 2);

    let chains = chains_from_service(&dev_pc_services(31), &devices(22), "cmservice")
        .await
        .unwrap();
    assert_eq!(chains.len(), 1);
    assert_eq!(chains[0].head().name, "CmService");

    let running = listing(&[("CmService", "CM", 4, 0)]);
    for name in ["CmService", "NoSuchService"] {
        assert!(
            chains_from_service(&running, &devices(22), name)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
