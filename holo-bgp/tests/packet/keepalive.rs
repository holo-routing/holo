//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use std::sync::LazyLock as Lazy;

use holo_bgp::neighbor::PeerType;
use holo_bgp::packet::error::{DecodeError, MessageHeaderError};
use holo_bgp::packet::message::{
    DecodeCxt, KeepaliveMsg, Message, NegotiatedCapability,
};

use super::{test_decode_msg, test_encode_msg};

static KEEPALIVE1: Lazy<(Vec<u8>, Message)> = Lazy::new(|| {
    (
        vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x13, 0x04,
        ],
        Message::Keepalive(KeepaliveMsg {}),
    )
});

#[test]
fn test_encode_keepalive1() {
    let (ref bytes, ref msg) = *KEEPALIVE1;
    test_encode_msg(bytes, msg);
}

#[test]
fn test_decode_keepalive1() {
    let (ref bytes, ref msg) = *KEEPALIVE1;
    test_decode_msg(bytes, msg);
}

#[test]
fn test_decode_keepalive_bad_length() {
    let cxt = DecodeCxt {
        peer_type: PeerType::Internal,
        peer_as: 65550,
        reject_as_sets: true,
        capabilities: [NegotiatedCapability::FourOctetAsNumber].into(),
    };

    // A KEEPALIVE message with one octet more than its fixed length.
    let bytes = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0x00, 0x14, 0x04, 0x00,
    ];
    let result = Message::decode(&bytes, &cxt);
    let Err(DecodeError::MessageHeader(error)) = &result else {
        panic!("unexpected decode result: {result:?}");
    };
    assert_eq!(*error, MessageHeaderError::BadMessageLength(20));
}
