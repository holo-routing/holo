//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use holo_northbound::yang_codegen;
use holo_yang as yang;
use yang5::context::ContextFlags;

fn main() {
    holo_platform::network_backend();

    let mut yang_ctx = yang::new_context(ContextFlags::SET_PRIV_PARSED);
    let modules = yang::implemented_modules::IGMP;
    yang::load_modules(&mut yang_ctx, modules);
    yang_codegen::build_yang_objects(&yang_ctx, modules, "yang_objects.rs");
    yang_codegen::build_yang_ops(&yang_ctx, modules, None, "yang_ops.rs");
    yang_codegen::build_yang_config(
        &yang_ctx,
        modules,
        Some("control-plane-protocol"),
        "yang_config.rs",
    );
}
