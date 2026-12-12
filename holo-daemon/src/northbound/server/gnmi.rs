//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::pin::Pin;
use std::time::SystemTime;

use holo_northbound::{Path, PathElem};
use holo_utils::auth::Users;
use holo_utils::task::Task;
use holo_yang::YANG_CTX;
use itertools::join;
use tokio::sync::mpsc::Sender;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_stream::wrappers::UnboundedReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::service::interceptor::InterceptedService;
use tonic::{Request, Response, Status, Streaming};
use tracing::{trace, trace_span};
use yang5::data::{Data, DataFormat, DataPrinterFlags, DataTree};
use yang5::schema::SchemaNodeKind;

use crate::config;
use crate::northbound::server::{api, grpc};

const GNMI_VERSION: &str = "0.8.1";

mod proto {
    #![allow(clippy::all)]
    tonic::include_proto!("gnmi");
    pub use g_nmi_server::{GNmi, GNmiServer};
}

mod gnmi_ext {
    #![allow(clippy::all)]
    tonic::include_proto!("gnmi_ext");
}

struct GNmiService {
    request_tx: Sender<api::client::Request>,
}

// ===== impl proto::Northbound =====

#[tonic::async_trait]
impl proto::GNmi for GNmiService {
    type SubscribeStream = Pin<
        Box<dyn Stream<Item = Result<proto::SubscribeResponse, Status>> + Send>,
    >;

    async fn capabilities(
        &self,
        grpc_request: Request<proto::CapabilityRequest>,
    ) -> Result<Response<proto::CapabilityResponse>, Status> {
        let yang_ctx = YANG_CTX.get().unwrap();
        let grpc_request = grpc_request.into_inner();
        trace_span!("northbound").in_scope(|| {
            trace_span!("server", name = "gnmi").in_scope(|| {
                trace!(data = ?grpc_request, "received Capabilities() request");
            });
        });

        // Fill-in supported YANG modules.
        let supported_models = yang_ctx
            .modules(true)
            .filter(|module| module.is_implemented())
            .map(|module| proto::ModelData {
                name: module.name().to_owned(),
                organization: module
                    .organization()
                    .unwrap_or_default()
                    .to_owned(),
                version: module.revision().unwrap_or_default().to_owned(),
            })
            .collect();

        // Fill-in supported data encodings.
        let supported_encodings = vec![
            proto::Encoding::Proto as i32,
            proto::Encoding::JsonIetf as i32,
        ];

        let reply = proto::CapabilityResponse {
            g_nmi_version: GNMI_VERSION.to_owned(),
            supported_models,
            supported_encodings,
            extension: Default::default(),
        };

        Ok(Response::new(reply))
    }

    async fn get(
        &self,
        grpc_request: Request<proto::GetRequest>,
    ) -> Result<Response<proto::GetResponse>, Status> {
        let grpc_request = grpc_request.into_inner();
        trace_span!("northbound").in_scope(|| {
            trace_span!("server", name = "gnmi").in_scope(|| {
                trace!(data = ?grpc_request, "received Get() request");
            });
        });

        // Get data type.
        let data_type =
            proto::get_request::DataType::try_from(grpc_request.r#type)
                .map_err(|_| Status::invalid_argument("Invalid data type"))?;

        // Get encoding type.
        let encoding = match proto::Encoding::try_from(grpc_request.encoding) {
            Ok(proto::Encoding::Proto) => proto::Encoding::Proto,
            Ok(proto::Encoding::JsonIetf) => proto::Encoding::JsonIetf,
            _ => return Err(Status::invalid_argument("Invalid data encoding")),
        };

        // Convert and relay gNMI request to the northbound.
        let mut notification = vec![];
        for path in grpc_request.path {
            let path = Path::from(path);

            // Retrieve the requested data from the northbound, merging
            // configuration and state data when both are requested.
            let dtree = match data_type {
                proto::get_request::DataType::Config => {
                    self.get_config(Some(path)).await?
                }
                proto::get_request::DataType::State
                | proto::get_request::DataType::Operational => {
                    self.get_state(Some(path)).await?
                }
                proto::get_request::DataType::All => {
                    let mut dtree = self.get_state(Some(path.clone())).await?;
                    let dtree_config = self.get_config(Some(path)).await?;
                    dtree.merge(&dtree_config).map_err(|_| {
                        Status::internal(
                            "Failed to merge configuration and state data",
                        )
                    })?;
                    dtree
                }
            };

            // Fill-in update message.
            let models = &grpc_request.use_models;
            let update = match encoding {
                proto::Encoding::Proto => Self::gen_update_proto(dtree, models),
                proto::Encoding::JsonIetf => {
                    Self::gen_update_ietf_json(dtree, models)
                }
                _ => unreachable!(),
            };

            // Fill-in gNMI response for this path.
            notification.push(proto::Notification {
                timestamp: get_timestamp(),
                prefix: None,
                update,
                delete: Default::default(),
                atomic: false,
            });
        }

        // Convert and relay northbound response to the gNMI client.
        #[allow(deprecated)]
        let grpc_response = proto::GetResponse {
            notification,
            error: None,
            extension: Default::default(),
        };
        Ok(Response::new(grpc_response))
    }

    async fn set(
        &self,
        grpc_request: Request<proto::SetRequest>,
    ) -> Result<Response<proto::SetResponse>, Status> {
        let yang_ctx = YANG_CTX.get().unwrap();
        let author = grpc::request_author(&grpc_request);
        let grpc_request = grpc_request.into_inner();
        trace_span!("northbound").in_scope(|| {
            trace_span!("server", name = "gnmi").in_scope(|| {
                trace!(data = ?grpc_request, "received Set() request");
            });
        });

        // Create candidate configuration.
        let mut candidate = if !grpc_request.replace.is_empty() {
            DataTree::new(yang_ctx)
        } else {
            self.get_config(None).await?
        };

        // Create oneshot channel to receive response back from the northbound.
        let (responder_tx, responder_rx) = oneshot::channel();

        // Paths to be deleted from the data tree.
        for entry in grpc_request.delete {
            let mut path = "/".to_owned();
            if let Some(prefix) = &grpc_request.prefix {
                path.push_str(&prefix.to_string());
            }
            path.push_str(&entry.to_string());

            // Edit candidate configuration.
            candidate.remove(&path).unwrap();
        }

        // Updates specifying elements to updated.
        for entry in grpc_request.replace.into_iter().chain(grpc_request.update)
        {
            let mut path = "/".to_owned();
            if let Some(prefix) = &grpc_request.prefix {
                path.push_str(&prefix.to_string());
            }
            if let Some(entry) = entry.path {
                path.push_str(&entry.to_string());
            }

            let value = entry.val.and_then(|val| val.into_opt_string());

            // Edit candidate configuration.
            let snode = yang_ctx
                .find_path(&path)
                .map_err(|error| Status::invalid_argument(error.to_string()))?;
            if matches!(
                snode.kind(),
                SchemaNodeKind::Leaf | SchemaNodeKind::LeafList
            ) {
                candidate.new_path(&path, value.as_deref(), false).map_err(
                    |error| Status::invalid_argument(error.to_string()),
                )?;
            } else {
                // TODO: parse subtree and merge onto candidate.
            }
        }

        // Convert and relay gNMI request to the northbound.
        let nb_request = api::client::CommitRequest {
            config: api::CommitConfiguration::Replace(candidate),
            author,
            comment: Default::default(),
            confirmed_timeout: 0,
            responder: responder_tx,
        };
        let nb_request = api::client::Request::Commit(nb_request);
        self.request_tx.send(nb_request).await.unwrap();

        // Receive response from the northbound.
        let _nb_response = responder_rx.await.unwrap()?;

        // Prepare and send response to the gNMI client.
        #[allow(deprecated)]
        let reply = proto::SetResponse {
            prefix: grpc_request.prefix,
            // TODO: fill updated/removed paths.
            response: Default::default(),
            message: None,
            timestamp: get_timestamp(),
            extension: Default::default(),
        };
        Ok(Response::new(reply))
    }

    async fn subscribe(
        &self,
        grpc_request: Request<Streaming<proto::SubscribeRequest>>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        use proto::subscribe_request::Request::Subscribe;
        use proto::subscribe_response::Response as Reply;

        let yang_ctx = YANG_CTX.get().unwrap();
        let grpc_request = grpc_request.into_inner().message().await?;
        trace_span!("northbound").in_scope(|| {
            trace_span!("server", name = "gnmi").in_scope(|| {
                trace!(data = ?grpc_request, "received Subscribe() request");
            });
        });

        let Some(Subscribe(list)) = grpc_request.and_then(|r| r.request) else {
            return Err(Status::invalid_argument(
                "Expected a SubscriptionList",
            ));
        };
        let gen_update = match list.encoding() {
            proto::Encoding::Proto => Self::gen_update_proto,
            proto::Encoding::JsonIetf => Self::gen_update_ietf_json,
            _ => return Err(Status::unimplemented("Unsupported encoding")),
        };

        if list.mode() != proto::subscription_list::Mode::Stream
            || list.subscription.is_empty()
        {
            return Err(Status::unimplemented("Expected a list to stream"));
        }

        // TODO: only YANG notifications can be subscribed to.
        let mut paths = vec![];
        for entry in &list.subscription {
            let mut path = list.prefix.clone().unwrap_or_default();
            path.elem
                .extend(entry.path.clone().unwrap_or_default().elem);
            let path = format!("/{path}");
            let snode = yang_ctx
                .find_path(&path)
                .map_err(|error| Status::invalid_argument(error.to_string()))?;
            if snode.kind() != SchemaNodeKind::Notification
                || entry.mode() == proto::SubscriptionMode::Sample
                || entry.heartbeat_interval != 0
            {
                return Err(Status::unimplemented(
                    "Only YANG notifications can be streamed, on change",
                ));
            }
            paths.push(path);
        }

        // Register subscription with the northbound.
        let (tx, rx) = mpsc::unbounded_channel();
        let nb_request =
            api::client::Request::Subscribe(api::client::SubscribeRequest {
                path: None,
                tx,
            });
        self.request_tx.send(nb_request).await.unwrap();

        // Notifications have no current value to send before the sync response.
        let updates = UnboundedReceiverStream::new(rx)
            .filter(move |notification| {
                paths.iter().any(|path| {
                    notification
                        .data
                        .find_xpath(path)
                        .is_ok_and(|mut dnodes| dnodes.next().is_some())
                })
            })
            .map(move |notification| {
                Reply::Update(proto::Notification {
                    timestamp: get_timestamp(),
                    update: gen_update(notification.data, &list.use_models),
                    ..Default::default()
                })
            });
        let output = tokio_stream::once(Reply::SyncResponse(true))
            .chain(updates)
            .map(|response| {
                Ok(proto::SubscribeResponse {
                    response: Some(response),
                    extension: Default::default(),
                })
            });
        Ok(Response::new(Box::pin(output)))
    }
}

impl GNmiService {
    fn gen_update_ietf_json(
        dtree: DataTree<'static>,
        _models: &[proto::ModelData],
    ) -> Vec<proto::Update> {
        dtree
            .reference()
            .unwrap()
            .inclusive_siblings()
            .map(|dnode| {
                let snode = dnode.schema();

                // Data node's path.
                #[allow(deprecated)]
                let path = proto::Path {
                    element: vec![],
                    origin: snode.module().name().to_owned(),
                    elem: dnode
                        .inclusive_ancestors()
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .map(|dnode| proto::PathElem {
                            name: dnode.schema().name().to_owned(),
                            key: dnode
                                .list_keys()
                                .map(|dnode| {
                                    (
                                        dnode.schema().name().to_owned(),
                                        dnode.value_canonical().unwrap(),
                                    )
                                })
                                .collect(),
                        })
                        .collect(),
                    target: String::new(),
                };

                // Data node's value.
                // TODO: filter by "use_models".
                let val = dnode
                    .print_string(
                        DataFormat::JSON,
                        DataPrinterFlags::WITH_SIBLINGS,
                    )
                    .unwrap();
                let val = proto::TypedValue {
                    value: Some(proto::typed_value::Value::JsonIetfVal(
                        val.into_bytes(),
                    )),
                };

                #[allow(deprecated)]
                proto::Update {
                    path: Some(path),
                    value: None,
                    val: Some(val),
                    duplicates: 0,
                }
            })
            .collect()
    }

    fn gen_update_proto(
        dtree: DataTree<'static>,
        _models: &[proto::ModelData],
    ) -> Vec<proto::Update> {
        dtree
            .traverse()
            .filter(|dnode| !dnode.schema().is_schema_only())
            .filter(|dnode| !dnode.schema().is_np_container())
            .filter(|dnode| !dnode.schema().is_list_key())
            .map(|dnode| {
                let snode = dnode.schema();

                // TODO: filter by "use_models".

                // Data node's path.
                #[allow(deprecated)]
                let path = proto::Path {
                    element: vec![],
                    origin: snode.module().name().to_owned(),
                    elem: dnode
                        .inclusive_ancestors()
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .map(|dnode| proto::PathElem {
                            name: dnode.schema().name().to_owned(),
                            key: dnode
                                .list_keys()
                                .map(|dnode| {
                                    (
                                        dnode.schema().name().to_owned(),
                                        dnode.value_canonical().unwrap(),
                                    )
                                })
                                .collect(),
                        })
                        .collect(),
                    target: String::new(),
                };
                // Data node's value.
                // TODO: use other types.
                let val = dnode.value_canonical().map(|v| proto::TypedValue {
                    value: Some(proto::typed_value::Value::StringVal(v)),
                });

                #[allow(deprecated)]
                proto::Update {
                    path: Some(path),
                    value: None,
                    val,
                    duplicates: 0,
                }
            })
            .collect()
    }

    async fn get_state(
        &self,
        path: Option<Path>,
    ) -> Result<DataTree<'static>, Status> {
        // Create oneshot channel to receive response back from the northbound.
        let (responder_tx, responder_rx) = oneshot::channel();

        // Send request to the northbound.
        let nb_request = api::client::GetStateRequest {
            path,
            responder: responder_tx,
        };
        let nb_request = api::client::Request::GetState(nb_request);
        self.request_tx.send(nb_request).await.unwrap();

        // Receive response from the northbound.
        let nb_response = responder_rx.await.unwrap()?;
        Ok(nb_response.dtree)
    }

    async fn get_config(
        &self,
        path: Option<Path>,
    ) -> Result<DataTree<'static>, Status> {
        // Create oneshot channel to receive response back from the northbound.
        let (responder_tx, responder_rx) = oneshot::channel();

        // Send request to the northbound.
        let nb_request = api::client::GetConfigRequest {
            path,
            responder: responder_tx,
        };
        let nb_request = api::client::Request::GetConfig(nb_request);
        self.request_tx.send(nb_request).await.unwrap();

        // Receive response from the northbound.
        let nb_response = responder_rx.await.unwrap()?;
        Ok(nb_response.dtree)
    }
}

// ===== From/TryFrom conversion methods =====

impl From<proto::Path> for Path {
    fn from(path: proto::Path) -> Self {
        Path {
            elems: path.elem.into_iter().map(PathElem::from).collect(),
        }
    }
}

impl From<proto::PathElem> for PathElem {
    fn from(elem: proto::PathElem) -> Self {
        PathElem {
            name: elem.name,
            keys: elem.key,
        }
    }
}

// ===== Display methods =====

impl std::fmt::Display for proto::Path {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let path = join(
            self.elem.iter().map(|pelm| {
                if pelm.key.is_empty() {
                    pelm.name.to_owned()
                } else {
                    let keys = join(
                        pelm.key
                            .iter()
                            .map(|(key, value)| format!("[{key}=\"{value}\"]")),
                        "",
                    );
                    format!("{}{}", pelm.name, keys)
                }
            }),
            "/",
        );

        write!(f, "{path}")
    }
}

impl proto::TypedValue {
    fn into_opt_string(self) -> Option<String> {
        use proto::typed_value::Value;

        self.value.and_then(|value| {
            match value {
                Value::StringVal(v) => Some(v),
                Value::IntVal(v) => Some(v.to_string()),
                Value::UintVal(v) => Some(v.to_string()),
                Value::BoolVal(v) => Some(if v {
                    "true".to_owned()
                } else {
                    "false".to_owned()
                }),
                Value::JsonVal(v) | Value::JsonIetfVal(v) => {
                    String::from_utf8(v).ok()
                }
                // TODO: support other data types.
                _ => None,
            }
        })
    }
}

// ===== global functions =====

fn get_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("System time before UNIX EPOCH!")
        .as_nanos() as i64
}

pub(crate) fn start(
    config: &config::Gnmi,
    request_tx: Sender<api::client::Request>,
    users: watch::Receiver<Users>,
) -> Vec<Task<()>> {
    config
        .address
        .iter()
        .map(|address| {
            let listener = grpc::Listener::Tcp(*address);
            let mut server = grpc::server_init(
                "gNMI",
                &listener,
                &config.tls,
                config.insecure,
            );
            let auth = grpc::Authenticator::new(
                users.clone(),
                &listener,
                config.insecure,
            );
            let service = GNmiService {
                request_tx: request_tx.clone(),
            };
            let router = server.add_service(InterceptedService::new(
                proto::GNmiServer::new(service)
                    .max_encoding_message_size(usize::MAX)
                    .max_decoding_message_size(usize::MAX),
                move |request| auth.intercept(request),
            ));

            Task::spawn(async move {
                grpc::serve("gNMI", listener, router).await;
            })
        })
        .collect()
}
