//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use yang5::data::{DataFormat, DataParserFlags, DataTree, DataValidationFlags};

use super::*;

#[test]
fn unsupported_policy_conditions_are_rejected() {
    let mut context = holo_yang::new_context();
    holo_yang::load_modules(&mut context, holo_yang::implemented_modules::POLICY);
    let context = Box::leak(Box::new(context));

    for (condition, supported) in [
        (r#""match-tag-set":{"tag-set":"tags"}"#, true),
        (r#""call-policy":"other""#, false),
        (r#""match-interface":{"interface":"eth0"}"#, false),
        (r#""match-route-type":{"route-type":["ietf-routing-policy:bgp-external"]}"#, false),
    ] {
        let json = format!(
            r#"{{"ietf-routing-policy:routing-policy":{{"policy-definitions":{{"policy-definition":[{{"name":"test","statements":{{"statement":[{{"name":"test","conditions":{{{condition}}},"actions":{{"policy-result":"reject-route"}}}}]}}}}]}}}}}}"#
        );
        // Test the provider's validation independently of leafref resolution.
        let config = DataTree::parse_string(context, json, DataFormat::JSON, DataParserFlags::STRICT | DataParserFlags::NO_VALIDATION, DataValidationFlags::empty()).unwrap();
        assert_eq!(Master::validation_fns().iter().all(|validate| validate(&config).is_ok()), supported, "{condition}");
    }
}
