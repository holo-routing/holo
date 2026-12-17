//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use holo_utils::bytes::BytesMut;
use holo_utils::capabilities;
use holo_utils::ip::{AddressFamily, IpAddrExt, IpAddrKind};
use holo_utils::socket::{
    SocketExt, TTL_MAX, TcpConnInfo, TcpListener, TcpSocket, TcpSocketExt,
    TcpStream, TcpStreamExt, TlsStream,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufWriter};
use tokio::sync::mpsc::error::SendError;
use tokio::sync::mpsc::{Sender, UnboundedReceiver};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, ServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::error::{Error, IoError, NbrRxError, TlsIoError};
use crate::packet::message::{DecodeCxt, EncodeCxt, Message};
use crate::tasks::messages::input::{NbrRxMsg, TcpAcceptMsg};
use crate::tasks::messages::output::NbrTxMsg;

const BGP_PORT: u16 = 179;

// BGP over TLS ALPN
pub(crate) const BOT_ALPN: &[u8; 5] = b"botls";

// ===== global functions =====

pub(crate) fn listen_socket(
    af: AddressFamily,
) -> Result<TcpListener, std::io::Error> {
    #[cfg(network_backend = "linux")]
    {
        // Create TCP socket.
        let socket = socket(af)?;

        // Bind socket.
        let sockaddr = SocketAddr::from((IpAddr::unspecified(af), BGP_PORT));
        socket.set_reuseaddr(true)?;
        capabilities::raise(|| socket.bind(sockaddr))?;

        // GTSM Procedure: set TTL to max for outgoing packets.
        match af {
            AddressFamily::Ipv4 => {
                socket.set_ipv4_ttl(TTL_MAX)?;
            }
            AddressFamily::Ipv6 => {
                socket.set_ipv6_unicast_hops(TTL_MAX)?;
            }
        }

        // Convert the socket into a TcpListener.
        let socket = socket.listen(4096)?;

        Ok(socket)
    }
    #[cfg(network_backend = "null")]
    {
        Ok(TcpListener {})
    }
}

pub(crate) fn listen_socket_md5sig_update(
    socket: &TcpListener,
    nbr_addr: &IpAddr,
    password: Option<&str>,
) {
    #[cfg(network_backend = "linux")]
    {
        if let Err(error) = socket.set_md5sig(nbr_addr, password) {
            IoError::TcpAuthError(error).log();
        }
    }
}

pub(crate) async fn tcp_listen_loop(
    listener: Arc<TcpListener>,
    tcp_acceptp: Sender<TcpAcceptMsg>,
) -> Result<(), SendError<TcpAcceptMsg>> {
    #[cfg(network_backend = "linux")]
    {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => match stream.conn_info() {
                    Ok(conn_info) => {
                        let msg = TcpAcceptMsg {
                            stream: Some(stream),
                            conn_info,
                        };
                        tcp_acceptp.send(msg).await?;
                    }
                    Err(error) => {
                        IoError::TcpInfoError(error).log();
                    }
                },
                Err(error) => {
                    IoError::TcpAcceptError(error).log();
                }
            }
        }
    }
    #[cfg(network_backend = "null")]
    {
        std::future::pending().await
    }
}

pub(crate) fn accepted_stream_init(
    stream: &TcpStream,
    af: AddressFamily,
    ttl: u8,
    ttl_security: Option<u8>,
    tcp_mss: Option<u16>,
) -> Result<(), std::io::Error> {
    #[cfg(network_backend = "linux")]
    {
        // Set TTL.
        match af {
            AddressFamily::Ipv4 => stream.set_ipv4_ttl(ttl)?,
            AddressFamily::Ipv6 => stream.set_ipv6_unicast_hops(ttl)?,
        }

        // Set TTL security check.
        if let Some(ttl_security_hops) = ttl_security {
            let ttl = TTL_MAX - ttl_security_hops + 1;
            match af {
                AddressFamily::Ipv4 => stream.set_ipv4_minttl(ttl)?,
                AddressFamily::Ipv6 => stream.set_ipv6_min_hopcount(ttl)?,
            }
        }

        // Set the TCP Maximum Segment Size.
        if let Some(tcp_mss) = tcp_mss {
            stream.set_mss(tcp_mss.into())?;
        }
    }

    Ok(())
}

pub(crate) async fn connect(
    remote_addr: IpAddr,
    local_addr: Option<IpAddr>,
    ttl: u8,
    ttl_security: Option<u8>,
    tcp_mss: Option<u16>,
    tcp_password: &Option<String>,
) -> Result<(TcpStream, TcpConnInfo), Error> {
    #[cfg(network_backend = "linux")]
    {
        let af = remote_addr.address_family();

        // Create TCP socket.
        let socket = socket(af).map_err(IoError::TcpSocketError)?;

        // Bind socket.
        if let Some(local_addr) = local_addr {
            let sockaddr = SocketAddr::from((local_addr, 0));
            socket
                .set_reuseaddr(true)
                .map_err(IoError::TcpSocketError)?;
            capabilities::raise(|| socket.bind(sockaddr))
                .map_err(IoError::TcpSocketError)?;
        }

        // Set TTL.
        match af {
            AddressFamily::Ipv4 => socket.set_ipv4_ttl(ttl),
            AddressFamily::Ipv6 => socket.set_ipv6_unicast_hops(ttl),
        }
        .map_err(IoError::TcpSocketError)?;

        // Set TTL security check.
        if let Some(ttl_security_hops) = ttl_security {
            let ttl = TTL_MAX - ttl_security_hops + 1;
            match af {
                AddressFamily::Ipv4 => socket.set_ipv4_minttl(ttl),
                AddressFamily::Ipv6 => socket.set_ipv6_min_hopcount(ttl),
            }
            .map_err(IoError::TcpSocketError)?;
        }

        // Set the TCP Maximum Segment Size.
        if let Some(tcp_mss) = tcp_mss {
            socket
                .set_mss(tcp_mss.into())
                .map_err(IoError::TcpSocketError)?;
        }

        // Set the TCP MD5 password.
        if let Some(tcp_password) = tcp_password {
            socket
                .set_md5sig(&remote_addr, Some(tcp_password))
                .map_err(IoError::TcpAuthError)?;
        }

        // Connect to remote address on the BGP port.
        let sockaddr = SocketAddr::from((remote_addr, BGP_PORT));
        let stream = socket
            .connect(sockaddr)
            .await
            .map_err(IoError::TcpConnectError)?;

        // Obtain TCP connection address/port information.
        let conn_info = stream.conn_info().map_err(IoError::TcpInfoError)?;

        Ok((stream, conn_info))
    }
    #[cfg(network_backend = "null")]
    {
        std::future::pending().await
    }
}

#[cfg(network_backend = "linux")]
async fn tls_alpn_check(
    mut stream: TlsStream<TcpStream>,
) -> Result<TlsStream<TcpStream>, std::io::Error> {
    let (_, conn) = stream.get_ref();
    if conn.alpn_protocol() != Some(BOT_ALPN) {
        // Enforce draft-wirtgen-bgp-tls-05 §3 and §4.5: Both the active and
        // passive peer must specify the "botls" ALPN. If it is not the case,
        // shutdown the TLS stream.
        let _ = stream.shutdown().await;
        Err(std::io::Error::new(
            ErrorKind::InvalidData,
            tokio_rustls::rustls::Error::NoApplicationProtocol,
        ))
    } else {
        Ok(stream)
    }
}

pub(crate) async fn tls_accept(
    config: Arc<ServerConfig>,
    tcp_stream: TcpStream,
) -> Result<TlsStream<TcpStream>, TlsIoError> {
    #[cfg(network_backend = "linux")]
    {
        let acceptor = TlsAcceptor::from(config);
        // TODO: Wrap in timer
        let stream = acceptor
            .accept(tcp_stream)
            .await
            .map(TlsStream::Server)
            .map_err(TlsIoError::AcceptError)?;

        tls_alpn_check(stream)
            .await
            .map_err(TlsIoError::AcceptError)
    }
    #[cfg(network_backend = "null")]
    {
        std::future::pending().await
    }
}

pub(crate) async fn tls_connect(
    config: Arc<ClientConfig>,
    tcp_stream: TcpStream,
    sni: ServerName<'static>,
) -> Result<TlsStream<TcpStream>, TlsIoError> {
    #[cfg(network_backend = "linux")]
    {
        // TODO: Add timer
        let connector = TlsConnector::from(config);
        let stream = connector
            .connect(sni, tcp_stream)
            .await
            .map(TlsStream::Client)
            .map_err(TlsIoError::ConnectError)?;

        tls_alpn_check(stream)
            .await
            .map_err(TlsIoError::ConnectError)
    }
    #[cfg(network_backend = "null")]
    {
        std::future::pending().await
    }
}

pub(crate) async fn nbr_write_loop<T>(
    stream: T,
    cxt: EncodeCxt,
    mut nbr_msg_txc: UnboundedReceiver<NbrTxMsg>,
) where
    T: AsyncWrite + Unpin,
{
    #[cfg(network_backend = "linux")]
    {
        let mut cxt = cxt;
        let mut stream = BufWriter::with_capacity(65536, stream);
        while let Some(msg) = nbr_msg_txc.recv().await {
            match msg {
                // Send message to the peer.
                NbrTxMsg::SendMessage { msg, .. } => {
                    let buf = msg.encode(&cxt);
                    if let Err(error) = stream.write_all(&buf).await {
                        IoError::TcpSendError(error).log();
                    }
                }
                // Send list of messages to the peer.
                NbrTxMsg::SendMessageList { msg_list, .. } => {
                    for msg in msg_list {
                        let buf = msg.encode(&cxt);
                        if let Err(error) = stream.write_all(&buf).await {
                            IoError::TcpSendError(error).log();
                        }
                    }
                }
                // Update negotiated capabilities.
                NbrTxMsg::UpdateCapabilities(caps) => cxt.capabilities = caps,
            }

            // Send any data still sitting in the write buffer.
            if let Err(error) = stream.flush().await {
                IoError::TcpSendError(error).log();
            }
        }

        // The tx channel is closed. Gracefully close the transport stream.
        let _ = stream.shutdown().await;
    }
    #[cfg(network_backend = "null")]
    {
        while nbr_msg_txc.recv().await.is_some() {}
    }
}

pub(crate) async fn nbr_read_loop<T>(
    stream: T,
    nbr_addr: IpAddr,
    conn_info: TcpConnInfo,
    cxt: DecodeCxt,
    nbr_msg_rxp: Sender<NbrRxMsg>,
) -> Result<(), SendError<NbrRxMsg>>
where
    T: AsyncRead + Unpin,
{
    #[cfg(network_backend = "linux")]
    {
        let (mut stream, mut cxt) = (stream, cxt);
        const BUF_SIZE: usize = 65535;
        let mut data = BytesMut::with_capacity(BUF_SIZE);

        loop {
            // Read data from the network.
            match data.read_from(&mut stream).await {
                Ok(0) => {
                    // Notify that the connection was closed by the remote end.
                    let msg = NbrRxMsg {
                        nbr_addr,
                        conn_info: Some(conn_info),
                        msg: Err(NbrRxError::TcpConnClosed),
                    };
                    nbr_msg_rxp.send(msg).await?;
                    return Ok(());
                }
                Ok(_) => {}
                Err(error) => {
                    let error_kind = error.kind();
                    IoError::TcpRecvError(error).log();
                    let error = match error_kind {
                        ErrorKind::UnexpectedEof => {
                            // Emitted by TLS when TCP connection has been
                            // closed without a clean TLS session shutdown.
                            NbrRxError::TcpConnClosed
                        }
                        ErrorKind::InvalidData => {
                            // Emitted by TlsStream on TLS-specific error.
                            NbrRxError::TlsError
                        }
                        _ => continue,
                    };
                    let msg = NbrRxMsg {
                        nbr_addr,
                        conn_info: Some(conn_info),
                        msg: Err(error),
                    };
                    nbr_msg_rxp.send(msg).await?;
                    return Ok(());
                }
            }

            // Decode message(s).
            loop {
                let msg_size = match Message::get_message_len(&data) {
                    Ok(Some(msg_size)) => msg_size,
                    Ok(None) => break,
                    Err(error) => {
                        // Upon receiving an invalid message length, stop
                        // reading and let the connection be closed, as
                        // specified by RFC 4271 Section 6.
                        let msg = NbrRxMsg {
                            nbr_addr,
                            conn_info: Some(conn_info),
                            msg: Err(NbrRxError::MsgDecodeError(error.into())),
                        };
                        nbr_msg_rxp.send(msg).await?;
                        return Ok(());
                    }
                };

                let msg = Message::decode(&data[0..msg_size], &cxt)
                    .map_err(NbrRxError::MsgDecodeError);
                data.try_advance(msg_size).unwrap();

                // Keep track of received capabilities as they influence how
                // some messages should be decoded.
                if let Ok(Message::Open(msg)) = &msg {
                    let capabilities = msg
                        .capabilities
                        .iter()
                        .map(|cap| cap.as_negotiated())
                        .collect::<BTreeSet<_>>();
                    cxt.capabilities = capabilities;
                }

                // Notify that the BGP message was received.
                let msg = NbrRxMsg {
                    nbr_addr,
                    conn_info: Some(conn_info.clone()),
                    msg,
                };
                nbr_msg_rxp.send(msg).await?;
            }
        }
    }
    #[cfg(network_backend = "null")]
    {
        std::future::pending().await
    }
}

// ===== helper functions =====

#[cfg(network_backend = "linux")]
fn socket(af: AddressFamily) -> Result<TcpSocket, std::io::Error> {
    let socket = match af {
        AddressFamily::Ipv4 => TcpSocket::new_v4()?,
        AddressFamily::Ipv6 => {
            let socket = TcpSocket::new_v6()?;
            socket.set_ipv6_only(true)?;
            socket
        }
    };

    // Set socket options.
    match af {
        AddressFamily::Ipv4 => {
            socket.set_ipv4_tos(libc::IPTOS_PREC_INTERNETCONTROL)?;
        }
        AddressFamily::Ipv6 => {
            socket.set_ipv6_tclass(libc::IPTOS_PREC_INTERNETCONTROL)?;
        }
    }

    Ok(socket)
}
