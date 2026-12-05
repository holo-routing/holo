//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use holo_northbound::configuration::ChangeOp;
use holo_utils::yang::{ContextExt, DataTreeExt};
use yang5::data::{DataFormat, DataParserFlags, DataTree, DataValidationFlags};

use super::*;

#[tokio::test]
async fn idle_time_configuration_preserves_forever_and_uint32_values() {
    holo_protocol::test::setup();
    let mut context = holo_yang::new_context();
    holo_yang::load_modules(&mut context, holo_yang::implemented_modules::BGP);
    context.cache_data_paths();
    let path = bgp::neighbors::neighbor::prefix_limit::idle_time::PATH;
    for (json_value, expected) in [("\"forever\"", PrefixLimitIdleTime::Forever), ("0", PrefixLimitIdleTime::Seconds(0)), ("4294967295", PrefixLimitIdleTime::Seconds(u32::MAX))] {
        let json = format!(
            r#"{{"ietf-routing:routing":{{"control-plane-protocols":{{"control-plane-protocol":[{{"type":"ietf-bgp:bgp","name":"test","ietf-bgp:bgp":{{"neighbors":{{"neighbor":[{{"remote-address":"192.0.2.1","peer-as":64513,"prefix-limit":{{"idle-time":{json_value}}}}}]}}}}}}]}}}}}}"#
        );
        let data = DataTree::parse_string(&context, json, DataFormat::JSON, DataParserFlags::STRICT, DataValidationFlags::NO_STATE).unwrap();
        let dnode = data.iter_path(path).next().unwrap();
        let parse = config::YANG_OPS_CONFIG.parse.get(path.as_ref()).unwrap();
        let ConfigChange::Neighbor(_, NeighborChange::Entry(NeighborEntryChange::PrefixLimitIdleTime(Some(value)))) = parse(ChangeOp::Modify, &dnode).unwrap() else {
            panic!("expected idle-time configuration");
        };
        assert_eq!(value, expected);
    }
}
