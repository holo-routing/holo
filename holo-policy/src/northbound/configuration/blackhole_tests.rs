//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use holo_northbound::configuration::ChangeOp;
use holo_utils::yang::{ContextExt, DataTreeExt};
use yang5::data::{DataFormat, DataParserFlags, DataTree, DataValidationFlags};

use super::*;

#[test]
fn blackhole_action_configuration() {
    use crate::northbound::yang_gen::routing_policy::policy_definitions::policy_definition::statements::statement::actions::bgp_actions::set_blackhole;

    let mut context = holo_yang::new_context();
    holo_yang::load_modules(&mut context, holo_yang::implemented_modules::POLICY);
    context.cache_data_paths();
    let mut policy = Policy {
        name: "test".into(),
        stmts: Default::default(),
    };
    apply_statement(&mut policy, "test".into(), PolicyDefinitionStatementChange::Create).unwrap();
    let action_type = PolicyActionType::Bgp(BgpPolicyActionType::SetBlackhole);

    for value in [true, false] {
        let json = format!(
            r#"{{"ietf-routing-policy:routing-policy":{{"policy-definitions":{{"policy-definition":[{{"name":"test","statements":{{"statement":[{{"name":"test","actions":{{"ietf-bgp-policy:bgp-actions":{{"holo-bgp-policy:set-blackhole":{value}}}}}}}]}}}}]}}}}}}"#
        );
        let data = DataTree::parse_string(&context, json, DataFormat::JSON, DataParserFlags::STRICT, DataValidationFlags::NO_STATE).unwrap();
        let dnode = data.iter_path(set_blackhole::PATH).next().unwrap();
        let parse = config::YANG_OPS_CONFIG.parse.get(set_blackhole::PATH.as_ref()).unwrap();
        for operation in [ChangeOp::Modify, ChangeOp::Delete] {
            let ConfigChange::PolicyDefinition(_, PolicyDefinitionChange::Entry(PolicyDefinitionEntryChange::Statement(_, change))) = parse(operation, &dnode).unwrap() else {
                panic!("expected a policy statement change");
            };
            apply_statement(&mut policy, "test".into(), change).unwrap();
            let action = policy.stmts["test"].actions.get(&action_type);
            if operation == ChangeOp::Delete {
                assert!(action.is_none());
            } else {
                assert!(matches!(action, Some(PolicyAction::Bgp(BgpPolicyAction::SetBlackhole(blackhole))) if *blackhole == value));
            }
        }
    }
}
