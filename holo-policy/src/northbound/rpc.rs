//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::io::ErrorKind;
use std::net::SocketAddr;

use holo_northbound::rpc::{Provider, RpcError, RpcErrorTag, RpcResult, YangOps, YangRpc};

use crate::Master;
use crate::northbound::yang_gen;

impl Provider for Master {
    const YANG_OPS: YangOps<Self> = yang_gen::ops::YANG_OPS_RPC;
}

impl YangRpc<Master> for yang_gen::reload_rtr_tls::ReloadRtrTls {
    fn invoke(&mut self, master: &mut Master) -> RpcResult {
        let (Some(ip), Some(port)) = (self.input.address, self.input.port) else {
            return Err(RpcError::new(RpcErrorTag::InvalidValue).with_message("cache address and port are required"));
        };
        let addr = SocketAddr::new(ip, port);
        master.caches.reload_tls(addr, &master.events, &master.ibus_tx).map_err(|e| {
            let tag = match e.kind() {
                ErrorKind::NotFound => RpcErrorTag::DataMissing,
                ErrorKind::InvalidInput => RpcErrorTag::InvalidValue,
                _ => RpcErrorTag::OperationFailed,
            };
            RpcError::new(tag).with_message(format!("RTR cache {addr}: {e}"))
        })
    }
}
