use super::test_support::*;
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;
use crate::utils::service::test_support::sc_query_list;

const HVSERVICE: &str = r"ROOT\HVSERVICE\0000";
fn dev(p: u32, id: &str, svc: &str) -> PnpDevice {
    PnpDevice {
        problem: p,
        class: "System".into(),
        instance_id: id.into(),
        name: String::new(),
        service: svc.into(),
        driver: String::new(),
    }
}
fn devs(hv: u32) -> Vec<PnpDevice> {
    vec![
        dev(22, r"ACPI\PNP0103\0", ""),
        dev(hv, HVSERVICE, "hvservice"),
    ]
}

#[tokio::test]
async fn chains_cycles_depth_and_driver_off() {
    for exit in [31, 298] {
        let cs = failing_chains(&dev_pc_services(exit), &devs(22))
            .await
            .unwrap();
        assert!(
            cs.len() == 1
                && cs[0].driver == "hvservice"
                && cs[0]
                    .services
                    .iter()
                    .map(|l| l.name.as_str())
                    .collect::<Vec<_>>()
                    == ["CmService", "HvHost"]
        );
    }
    assert!(
        failing_chains(&dev_pc_services(31), &devs(0))
            .await
            .unwrap()
            .is_empty()
    );
    let ref_m = MockCommandRunner::new();
    ref_m.add_response("query type= service", CmdOutput::failed(5, "d"));
    assert!(failing_chains(&ref_m, &devs(22)).await.is_err());

    let cyc = MockCommandRunner::new();
    cyc.add_response(
        "query type= service",
        CmdOutput::ok(sc_query_list(&[("A", "A", 1, 1068), ("B", "B", 1, 1068)])),
    );
    cyc.add_response("qc A", depends_on("A", &["B", "gone"]));
    cyc.add_response("qc B", depends_on("B", &["A"]));
    cyc.add_response(
        "qc gone",
        CmdOutput::with_output(1060, decode_output(QC_MISSING), ""),
    );
    assert!(failing_chains(&cyc, &devs(22)).await.unwrap().is_empty());

    let names: Vec<_> = (0..10).map(|i| format!("S{i}")).collect();
    let deep = MockCommandRunner::new();
    let list: Vec<_> = names
        .iter()
        .map(|n| (n.as_str(), n.as_str(), 1, 1068))
        .collect();
    deep.add_response("query type= service", CmdOutput::ok(sc_query_list(&list)));
    for (i, n) in names.iter().enumerate() {
        deep.add_response(
            format!("qc {n}"),
            depends_on(n, &[names.get(i + 1).map_or("hvservice", String::as_str)]),
        );
    }
    deep.add_response("qc hvservice", CmdOutput::ok(decode_output(QC_HVSERVICE)));
    let dc = failing_chains(&deep, &devs(22)).await.unwrap();
    assert!(dc.len() == 1 && dc[0].head().name == "S4" && dc[0].services.len() == MAX_DEPTH);

    let f = failing(&waits_for_a_switched_off_driver(), &[])
        .await
        .unwrap();
    assert!(f.chains.is_empty() && f.drivers_off.len() == 1 && f.drivers_off[0].driver == "cdfs");
    let wd = failing(
        &waits_for_a_switched_off_driver(),
        &[dev(22, r"SCSI\CD\1", "cdfs")],
    )
    .await
    .unwrap();
    assert!(wd.drivers_off.is_empty() && wd.chains.len() == 1);
    for m in [
        waits_for_driver(1077, qc_driver_off(), query_driver_off()),
        waits_for_driver(
            1068,
            qc_driver_off().replace("4   DISABLED", "3   DEMAND_START"),
            query_driver_off(),
        ),
        waits_for_driver(
            1068,
            qc_driver_off(),
            query_driver_off().replace("1  STOPPED", "4  RUNNING"),
        ),
    ] {
        assert_eq!(failing(&m, &[]).await.unwrap(), Failing::default());
    }
    assert_eq!(
        chains_from_service(&dev_pc_services(31), &devs(22), "cmservice")
            .await
            .unwrap()[0]
            .head()
            .name,
        "CmService"
    );
}
