use arbitrary::{Arbitrary, Unstructured};
use holo_bgp::packet::attribute::AsPath;
use holo_bgp::packet::error::MessageHeaderError;
use holo_bgp::packet::iana::AttrType;
use holo_bgp::packet::message::{DecodeCxt, Message};
use holo_utils::bytes::Bytes;

#[test]
fn small_buffer() {
    // This reproduces a panic found using fuzz testing.
    // It's a proof-of-concept to explore the feasibility of creating
    // unit tests for issues found by fuzzing inputs. It should run much
    // faster than the fuzz tests.
    let mut u = Unstructured::new(&[4u8]);
    let mut v = Unstructured::new(&[0u8]);
    let mut w = Unstructured::new(&[0u8]);
    let mut x = Unstructured::new(&[0u8]);

    if let Ok(mut buf) = Bytes::arbitrary(&mut u)
        && let Ok(cxt) = DecodeCxt::arbitrary(&mut v)
        && let Ok(attr_type) = AttrType::arbitrary(&mut w)
        && let Ok(four_byte_asn_cap) = bool::arbitrary(&mut x)
    {
        let _ = AsPath::decode(
            &mut buf,
            &cxt,
            attr_type,
            four_byte_asn_cap,
            &mut None,
        );
    }
}

#[test]
fn bad_message_length() {
    // A message length out of the valid range must be reported as soon as
    // the header is received, not wait for more data.
    for msg_len in [0, 18, 4097, 65535] {
        let mut bytes = vec![0xff; 16];
        bytes.extend_from_slice(&u16::to_be_bytes(msg_len));
        bytes.push(0x04);

        assert_eq!(
            Message::get_message_len(&bytes),
            Err(MessageHeaderError::BadMessageLength(msg_len))
        );
    }
}
