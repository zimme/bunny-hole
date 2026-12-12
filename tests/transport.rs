use bunny_hole::Endpoint;
use bunny_hole::transport::*;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU16;

fn limits() -> Limits {
    Limits::default()
}

fn port(p: u16) -> NonZeroU16 {
    NonZeroU16::new(p).unwrap()
}

fn sid(v: u64) -> StreamId {
    StreamId::new(v).unwrap()
}

fn rid(v: u64) -> RouteId {
    RouteId::new(v).unwrap()
}

fn aid(v: u64) -> AssociationId {
    AssociationId::new(v).unwrap()
}

fn quic(datagrams: bool) -> Capabilities {
    Capabilities::new(Transport::Quic, datagrams).unwrap()
}

fn all_messages() -> Vec<Message> {
    vec![
        Message::Hello {
            capabilities: quic(true),
        },
        Message::Hello {
            capabilities: Capabilities::new(Transport::Wss, false).unwrap(),
        },
        Message::HelloAck {
            capabilities: quic(true),
            max_streams: 128,
            max_datagram_bytes: 1200,
        },
        Message::HelloAck {
            capabilities: quic(false),
            max_streams: 1,
            max_datagram_bytes: 0,
        },
        Message::Ping { nonce: u64::MAX },
        Message::Pong { nonce: 0 },
        Message::StreamOpen(StreamOpen {
            stream: sid(1),
            route: rid(7),
            target: OpenTarget::Http {
                host: "api.example.com".into(),
            },
            viewer: Some(Viewer::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))),
        }),
        Message::StreamOpen(StreamOpen {
            stream: sid(MAX_ID),
            route: rid(MAX_ID),
            target: OpenTarget::Tcp { port: port(65535) },
            viewer: Some(Viewer::new("2001:db8::1".parse().unwrap())),
        }),
        Message::StreamOpen(StreamOpen {
            stream: sid(2),
            route: rid(7),
            target: OpenTarget::Tcp { port: port(22) },
            viewer: None,
        }),
        Message::StreamClose {
            stream: sid(1),
            reason: CloseReason::Cancelled,
        },
        Message::AssociationOpen {
            association: aid(3),
            route: rid(9),
            port: port(5353),
        },
        Message::AssociationClose {
            association: aid(3),
            reason: CloseReason::Timeout,
        },
        Message::Close {
            reason: CloseReason::Normal,
        },
    ]
}

#[test]
fn every_message_and_close_reason_round_trips() {
    for m in all_messages() {
        let bytes = encode_frame(&m, &limits()).unwrap();
        assert_eq!(
            decode_frame(&bytes, &limits()).unwrap(),
            (m.clone(), bytes.len())
        );
        assert_eq!(read_frame(&mut bytes.as_slice(), &limits()).unwrap(), m);
    }
    for reason in [
        CloseReason::Normal,
        CloseReason::Cancelled,
        CloseReason::Timeout,
        CloseReason::Revoked,
        CloseReason::Superseded,
        CloseReason::RouteGone,
        CloseReason::LimitExceeded,
        CloseReason::ProtocolError,
        CloseReason::Unavailable,
        CloseReason::Internal,
    ] {
        let m = Message::Close { reason };
        let bytes = encode_frame(&m, &limits()).unwrap();
        assert_eq!(decode_frame(&bytes, &limits()).unwrap().0, m);
    }
}

#[test]
fn consecutive_frames_report_consumed_length() {
    let a = encode_frame(&Message::Ping { nonce: 1 }, &limits()).unwrap();
    let b = encode_frame(&Message::Pong { nonce: 1 }, &limits()).unwrap();
    let both = [a.clone(), b].concat();
    let (m, used) = decode_frame(&both, &limits()).unwrap();
    assert_eq!(m, Message::Ping { nonce: 1 });
    assert_eq!(used, a.len());
}

#[test]
fn every_truncation_is_rejected() {
    for m in all_messages() {
        let bytes = encode_frame(&m, &limits()).unwrap();
        for cut in 0..bytes.len() {
            assert_eq!(
                decode_frame(&bytes[..cut], &limits()).unwrap_err(),
                FrameError::Truncated,
                "{m:?} cut at {cut}"
            );
            assert_eq!(
                read_frame(&mut &bytes[..cut], &limits()).unwrap_err(),
                FrameError::Truncated
            );
        }
    }
}

fn frame(version: u8, kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![version, kind];
    v.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn field(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend_from_slice(&(value.len() as u16).to_be_bytes());
    v.extend_from_slice(value);
    v
}

const PING: u8 = 3;
const STREAM_OPEN: u8 = 5;
const NONCE: u8 = 0x0B;

#[test]
fn unsupported_version_and_unknown_kind_are_rejected() {
    for v in [0u8, 2, 255] {
        assert_eq!(
            decode_frame(&frame(v, PING, &field(NONCE, &[0; 8])), &limits()).unwrap_err(),
            FrameError::UnsupportedVersion(v)
        );
    }
    for k in [0u8, 10, 255] {
        assert_eq!(
            decode_frame(&frame(WIRE_VERSION, k, &[]), &limits()).unwrap_err(),
            FrameError::UnknownKind(k)
        );
    }
}

#[test]
fn unknown_mandatory_fields_fail_but_unknown_optional_fields_are_skipped() {
    let mut p = field(NONCE, &[0; 8]);
    p.extend(field(0x7F, b"x"));
    assert_eq!(
        decode_frame(&frame(WIRE_VERSION, PING, &p), &limits()).unwrap_err(),
        FrameError::UnknownMandatoryField(0x7F)
    );
    let mut p = field(NONCE, &[0; 8]);
    p.extend(field(0xFF, b"x"));
    assert_eq!(
        decode_frame(&frame(WIRE_VERSION, PING, &p), &limits())
            .unwrap()
            .0,
        Message::Ping { nonce: 0 }
    );
}

#[test]
fn duplicate_missing_unexpected_and_malformed_fields_are_rejected() {
    let dup = [field(NONCE, &[0; 8]), field(NONCE, &[1; 8])].concat();
    assert_eq!(
        decode_frame(&frame(WIRE_VERSION, PING, &dup), &limits()).unwrap_err(),
        FrameError::DuplicateField(NONCE)
    );
    assert_eq!(
        decode_frame(&frame(WIRE_VERSION, PING, &[]), &limits()).unwrap_err(),
        FrameError::MissingField(NONCE)
    );
    let extra = [field(NONCE, &[0; 8]), field(0x04, &[0; 8])].concat();
    assert_eq!(
        decode_frame(&frame(WIRE_VERSION, PING, &extra), &limits()).unwrap_err(),
        FrameError::UnexpectedField(0x04)
    );
    // field header cut short, and field length running past the payload
    for p in [vec![NONCE, 0], vec![NONCE, 0, 8, 1, 2]] {
        assert_eq!(
            decode_frame(&frame(WIRE_VERSION, PING, &p), &limits()).unwrap_err(),
            FrameError::MalformedField
        );
    }
    assert_eq!(
        decode_frame(
            &frame(WIRE_VERSION, PING, &field(NONCE, &[0; 7])),
            &limits()
        )
        .unwrap_err(),
        FrameError::InvalidValue(NONCE)
    );
}

fn open_payload(protocol: u8, extra: &[Vec<u8>]) -> Vec<u8> {
    let mut p = field(0x03, &1u64.to_be_bytes());
    p.extend(field(0x04, &1u64.to_be_bytes()));
    p.extend(field(0x05, &[protocol]));
    for e in extra {
        p.extend(e);
    }
    p
}

#[test]
fn invalid_protocol_address_combinations_are_rejected() {
    let host = field(0x06, b"api.example.com");
    let tcp_port = field(0x07, &80u16.to_be_bytes());
    let cases: [(u8, Vec<Vec<u8>>, FrameError); 7] = [
        (
            1,
            vec![host.clone(), tcp_port.clone()],
            FrameError::InvalidCombination,
        ),
        (
            2,
            vec![tcp_port.clone(), host.clone()],
            FrameError::InvalidCombination,
        ),
        (3, vec![tcp_port.clone()], FrameError::InvalidCombination),
        (9, vec![host.clone()], FrameError::InvalidValue(0x05)),
        (1, vec![], FrameError::MissingField(0x06)),
        (2, vec![], FrameError::MissingField(0x07)),
        (
            2,
            vec![field(0x07, &0u16.to_be_bytes())],
            FrameError::InvalidValue(0x07),
        ),
    ];
    for (proto, extra, want) in cases {
        assert_eq!(
            decode_frame(
                &frame(WIRE_VERSION, STREAM_OPEN, &open_payload(proto, &extra)),
                &limits()
            )
            .unwrap_err(),
            want
        );
    }
}

#[test]
fn hostnames_must_be_exact_lowercase_names() {
    for bad in [
        "API.example.com",
        "localhost",
        "a..b",
        "-a.example.com",
        "a_b.example.com",
        "",
        "a b.com",
    ] {
        let p = open_payload(1, &[field(0x06, bad.as_bytes())]);
        assert_eq!(
            decode_frame(&frame(WIRE_VERSION, STREAM_OPEN, &p), &limits()).unwrap_err(),
            FrameError::InvalidValue(0x06),
            "{bad:?}"
        );
        let m = Message::StreamOpen(StreamOpen {
            stream: sid(1),
            route: rid(1),
            target: OpenTarget::Http { host: bad.into() },
            viewer: None,
        });
        assert!(encode_frame(&m, &limits()).is_err(), "{bad:?}");
    }
    let p = open_payload(1, &[field(0x06, &[0xFF, 0xFE])]);
    assert_eq!(
        decode_frame(&frame(WIRE_VERSION, STREAM_OPEN, &p), &limits()).unwrap_err(),
        FrameError::InvalidValue(0x06)
    );
}

#[test]
fn zero_and_out_of_range_ids_are_rejected() {
    assert_eq!(StreamId::new(0), Err(IdError::Zero));
    assert_eq!(RouteId::new(MAX_ID + 1), Err(IdError::OutOfRange));
    assert_eq!(Generation::new(0), Err(IdError::Zero));
    assert_eq!(AssociationId::new(u64::MAX), Err(IdError::OutOfRange));
    assert_eq!(SessionId::new([0; 16]), Err(IdError::Zero));
    assert_eq!(Generation::new(MAX_ID).unwrap().get(), MAX_ID);
    let p = [field(0x03, &0u64.to_be_bytes()), field(0x0A, &[1])].concat();
    assert_eq!(
        decode_frame(&frame(WIRE_VERSION, 6, &p), &limits()).unwrap_err(),
        FrameError::InvalidValue(0x03)
    );
}

#[test]
fn unknown_close_reason_is_rejected() {
    for code in [0u8, 11, 255] {
        assert_eq!(
            decode_frame(&frame(WIRE_VERSION, 9, &field(0x0A, &[code])), &limits()).unwrap_err(),
            FrameError::InvalidValue(0x0A)
        );
    }
}

// ---- capabilities ----

#[test]
fn wss_cannot_offer_datagrams_and_udp_needs_negotiated_datagrams() {
    assert_eq!(
        Capabilities::new(Transport::Wss, true),
        Err(CapabilityError::DatagramsNeedQuic)
    );
    let n = quic(true).negotiate(&quic(true)).unwrap();
    assert!(n.udp_available() && n.streams_available());
    for (a, b) in [(true, false), (false, true), (false, false)] {
        assert!(!quic(a).negotiate(&quic(b)).unwrap().udp_available());
    }
    let wss = Capabilities::new(Transport::Wss, false).unwrap();
    let n = wss.negotiate(&wss).unwrap();
    assert!(n.streams_available() && !n.udp_available());
    assert_eq!(
        wss.negotiate(&quic(true)),
        Err(CapabilityError::TransportMismatch)
    );
}

#[test]
fn wire_rejects_wss_with_datagrams_and_inconsistent_ack() {
    let p = [field(0x01, &[2]), field(0x02, &[1])].concat();
    assert_eq!(
        decode_frame(&frame(WIRE_VERSION, 1, &p), &limits()).unwrap_err(),
        FrameError::Capability(CapabilityError::DatagramsNeedQuic)
    );
    for bad in [
        [field(0x01, &[3]), field(0x02, &[0])].concat(),
        [field(0x01, &[1]), field(0x02, &[2])].concat(),
    ] {
        assert!(matches!(
            decode_frame(&frame(WIRE_VERSION, 1, &bad), &limits()).unwrap_err(),
            FrameError::InvalidValue(_)
        ));
    }
    let ack = |datagrams: u8, max_dg: u32, streams: u32| {
        [
            field(0x01, &[1]),
            field(0x02, &[datagrams]),
            field(0x0C, &streams.to_be_bytes()),
            field(0x0D, &max_dg.to_be_bytes()),
        ]
        .concat()
    };
    assert!(decode_frame(&frame(WIRE_VERSION, 2, &ack(0, 1200, 1)), &limits()).is_err());
    assert!(decode_frame(&frame(WIRE_VERSION, 2, &ack(1, 0, 1)), &limits()).is_err());
    assert!(decode_frame(&frame(WIRE_VERSION, 2, &ack(1, 1201, 1)), &limits()).is_err());
    assert!(decode_frame(&frame(WIRE_VERSION, 2, &ack(1, 1200, 0)), &limits()).is_err());
    assert!(decode_frame(&frame(WIRE_VERSION, 2, &ack(1, 1200, 1)), &limits()).is_ok());
}

// ---- limits ----

#[test]
fn default_limits_are_valid_and_conservative() {
    let l = Limits::new(LimitsConfig::default()).unwrap();
    assert_eq!(l, Limits::default());
    assert!(l.max_control_frame_bytes() <= 64 * 1024);
    assert!(l.max_datagram_bytes() <= 1200);
    assert!(l.max_streams_per_session() <= l.max_concurrent_streams());
    assert!(l.handshake_timeout() <= l.operation_timeout());
}

#[test]
fn zero_limits_are_rejected() {
    let d = LimitsConfig::default;
    let zero = std::time::Duration::ZERO;
    let cases = [
        LimitsConfig {
            max_control_frame_bytes: 0,
            ..d()
        },
        LimitsConfig {
            max_stream_frame_bytes: 0,
            ..d()
        },
        LimitsConfig {
            max_concurrent_streams: 0,
            ..d()
        },
        LimitsConfig {
            max_streams_per_session: 0,
            ..d()
        },
        LimitsConfig {
            max_queued_bytes: 0,
            ..d()
        },
        LimitsConfig {
            max_datagram_bytes: 0,
            ..d()
        },
        LimitsConfig {
            max_datagrams_per_second: 0,
            ..d()
        },
        LimitsConfig {
            idle_timeout: zero,
            ..d()
        },
        LimitsConfig {
            handshake_timeout: zero,
            ..d()
        },
        LimitsConfig {
            operation_timeout: zero,
            ..d()
        },
    ];
    for c in cases {
        assert!(matches!(Limits::new(c), Err(LimitError::Zero(_))), "{c:?}");
    }
}

#[test]
fn maximum_limits_are_accepted_and_one_over_is_rejected() {
    let d = LimitsConfig::default;
    let day = ceiling::DEADLINE;
    let max = LimitsConfig {
        max_control_frame_bytes: ceiling::CONTROL_FRAME_BYTES,
        max_stream_frame_bytes: ceiling::STREAM_FRAME_BYTES,
        max_concurrent_streams: ceiling::STREAMS,
        max_streams_per_session: ceiling::STREAMS,
        max_queued_bytes: ceiling::QUEUED_BYTES,
        max_datagram_bytes: ceiling::DATAGRAM_BYTES,
        max_datagrams_per_second: ceiling::DATAGRAMS_PER_SECOND,
        idle_timeout: day,
        handshake_timeout: day,
        operation_timeout: day,
    };
    assert!(Limits::new(max).is_ok());
    let over = [
        LimitsConfig {
            max_control_frame_bytes: ceiling::CONTROL_FRAME_BYTES + 1,
            ..max
        },
        LimitsConfig {
            max_stream_frame_bytes: ceiling::STREAM_FRAME_BYTES + 1,
            ..max
        },
        LimitsConfig {
            max_concurrent_streams: ceiling::STREAMS + 1,
            ..max
        },
        LimitsConfig {
            max_streams_per_session: ceiling::STREAMS + 1,
            ..max
        },
        LimitsConfig {
            max_queued_bytes: ceiling::QUEUED_BYTES + 1,
            ..max
        },
        LimitsConfig {
            max_datagram_bytes: ceiling::DATAGRAM_BYTES + 1,
            ..max
        },
        LimitsConfig {
            max_datagrams_per_second: ceiling::DATAGRAMS_PER_SECOND + 1,
            ..max
        },
        LimitsConfig {
            idle_timeout: day + std::time::Duration::from_nanos(1),
            ..max
        },
        LimitsConfig {
            handshake_timeout: day + std::time::Duration::from_nanos(1),
            ..max
        },
        LimitsConfig {
            operation_timeout: day + std::time::Duration::from_nanos(1),
            ..max
        },
    ];
    for c in over {
        assert!(
            matches!(Limits::new(c), Err(LimitError::AboveCeiling(_))),
            "{c:?}"
        );
    }
    // minimum of one everywhere is valid
    let one = LimitsConfig {
        max_control_frame_bytes: 1,
        max_stream_frame_bytes: 1,
        max_concurrent_streams: 1,
        max_streams_per_session: 1,
        max_queued_bytes: 1,
        max_datagram_bytes: 1,
        max_datagrams_per_second: 1,
        idle_timeout: std::time::Duration::from_nanos(1),
        handshake_timeout: std::time::Duration::from_nanos(1),
        operation_timeout: std::time::Duration::from_nanos(1),
    };
    assert!(Limits::new(one).is_ok());
    assert_eq!(
        Limits::new(LimitsConfig {
            max_streams_per_session: 2,
            max_concurrent_streams: 1,
            ..d()
        }),
        Err(LimitError::Inconsistent("max_streams_per_session"))
    );
    assert_eq!(
        Limits::new(LimitsConfig {
            max_stream_frame_bytes: 100,
            max_queued_bytes: 99,
            ..d()
        }),
        Err(LimitError::Inconsistent("max_stream_frame_bytes"))
    );
}

fn small_limits(cap: u32) -> Limits {
    Limits::new(LimitsConfig {
        max_control_frame_bytes: cap,
        ..LimitsConfig::default()
    })
    .unwrap()
}

/// A reader that serves only `data` and counts what was consumed.
struct Counting<'a> {
    data: &'a [u8],
    read: usize,
}

impl Read for Counting<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.data.len() - self.read);
        buf[..n].copy_from_slice(&self.data[self.read..self.read + n]);
        self.read += n;
        Ok(n)
    }
}

#[test]
fn frame_at_cap_is_accepted_one_over_is_rejected() {
    let m = Message::Ping { nonce: 5 };
    let len = encode_frame(&m, &limits()).unwrap().len() - HEADER_LEN;
    let exact = small_limits(len as u32);
    assert!(encode_frame(&m, &exact).is_ok());
    let bytes = encode_frame(&m, &exact).unwrap();
    assert_eq!(decode_frame(&bytes, &exact).unwrap().0, m);
    let under = small_limits(len as u32 - 1);
    assert!(matches!(
        encode_frame(&m, &under),
        Err(FrameError::TooLarge { .. })
    ));
    assert!(matches!(
        decode_frame(&bytes, &under),
        Err(FrameError::TooLarge { .. })
    ));
}

#[test]
fn oversize_declared_length_is_rejected_before_payload_is_read_or_allocated() {
    // The declared length is one over the cap and the payload bytes never arrive. A
    // check made only after reading the payload would report Truncated instead.
    let cap = limits().max_control_frame_bytes();
    for declared in [cap + 1, u32::MAX] {
        let mut header = vec![WIRE_VERSION, PING];
        header.extend_from_slice(&declared.to_be_bytes());
        let err = FrameError::TooLarge { declared, max: cap };
        assert_eq!(decode_frame(&header, &limits()).unwrap_err(), err);
        assert_eq!(parse_header(&header, &limits()).unwrap_err(), err);
        let mut r = Counting {
            data: &header,
            read: 0,
        };
        assert_eq!(read_frame(&mut r, &limits()).unwrap_err(), err);
        assert_eq!(r.read, HEADER_LEN, "must not read payload bytes");
    }
    let at_cap = {
        let mut h = vec![WIRE_VERSION, PING];
        h.extend_from_slice(&cap.to_be_bytes());
        h
    };
    assert_eq!(parse_header(&at_cap, &limits()).unwrap().len, cap);
}

#[test]
fn header_checks_precede_length_checks() {
    let mut h = vec![9, PING];
    h.extend_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        parse_header(&h, &limits()).unwrap_err(),
        FrameError::UnsupportedVersion(9)
    );
}

#[test]
fn oversize_fields_cannot_be_encoded() {
    let m = Message::StreamOpen(StreamOpen {
        stream: sid(1),
        route: rid(1),
        target: OpenTarget::Http {
            host: "a".repeat(70_000),
        },
        viewer: None,
    });
    assert!(encode_frame(&m, &limits()).is_err());
    let long = format!("{}.example.com", "a".repeat(250));
    let p = open_payload(1, &[field(0x06, long.as_bytes())]);
    assert_eq!(
        decode_frame(&frame(WIRE_VERSION, STREAM_OPEN, &p), &limits()).unwrap_err(),
        FrameError::InvalidValue(0x06)
    );
}

// ---- session binding ----

fn lease(route: u64, public: Endpoint, revision: u64) -> RouteLease {
    RouteLease {
        route: rid(route),
        public,
        revision,
    }
}

fn context(datagrams: bool, limits: Limits) -> SessionContext {
    SessionContext::new(
        SessionId::new([7; 16]).unwrap(),
        Generation::new(3).unwrap(),
        quic(datagrams).negotiate(&quic(datagrams)).unwrap(),
        limits,
        vec![
            lease(1, Endpoint::Http("api.example.com".into()), 11),
            lease(2, Endpoint::Tcp(port(2222)), 12),
            lease(3, Endpoint::Udp(port(5353)), 13),
        ],
    )
    .unwrap()
}

fn open_http(stream: u64, route: u64, host: &str) -> Message {
    Message::StreamOpen(StreamOpen {
        stream: sid(stream),
        route: rid(route),
        target: OpenTarget::Http { host: host.into() },
        viewer: None,
    })
}

#[test]
fn authorization_comes_from_context_leases_not_frame_fields() {
    let mut c = context(true, limits());
    let d = c
        .admit(&open_http(1, 1, "api.example.com"))
        .unwrap()
        .unwrap();
    assert_eq!(
        d,
        Dispatch {
            generation: Generation::new(3).unwrap(),
            route: rid(1),
            revision: 11
        }
    );
    assert_eq!(c.session(), SessionId::new([7; 16]).unwrap());
    // unknown route, wrong host for a known route, wrong protocol for a known route
    assert_eq!(
        c.admit(&open_http(2, 99, "api.example.com")),
        Err(AdmitError::UnknownRoute)
    );
    assert_eq!(
        c.admit(&open_http(2, 1, "other.example.com")),
        Err(AdmitError::EndpointMismatch)
    );
    let tcp = |stream, route, p| {
        Message::StreamOpen(StreamOpen {
            stream: sid(stream),
            route: rid(route),
            target: OpenTarget::Tcp { port: port(p) },
            viewer: None,
        })
    };
    assert_eq!(c.admit(&tcp(2, 1, 2222)), Err(AdmitError::EndpointMismatch));
    assert_eq!(c.admit(&tcp(2, 2, 2223)), Err(AdmitError::EndpointMismatch));
    assert_eq!(c.admit(&tcp(2, 3, 5353)), Err(AdmitError::EndpointMismatch));
    assert!(c.admit(&tcp(2, 2, 2222)).unwrap().is_some());
    // rejected opens consumed nothing
    assert_eq!(c.open_count(), 2);
}

#[test]
fn duplicate_reused_and_unknown_stream_ids_are_rejected() {
    let mut c = context(true, limits());
    c.admit(&open_http(5, 1, "api.example.com")).unwrap();
    assert_eq!(
        c.admit(&open_http(5, 1, "api.example.com")),
        Err(AdmitError::DuplicateId)
    );
    assert_eq!(
        c.admit(&open_http(4, 1, "api.example.com")),
        Err(AdmitError::DuplicateId)
    );
    let close = |s| Message::StreamClose {
        stream: sid(s),
        reason: CloseReason::Normal,
    };
    assert_eq!(c.admit(&close(9)), Err(AdmitError::UnknownStream));
    assert_eq!(c.admit(&close(5)), Ok(None));
    assert_eq!(c.admit(&close(5)), Err(AdmitError::UnknownStream));
    // a closed id is never reusable
    assert_eq!(
        c.admit(&open_http(5, 1, "api.example.com")),
        Err(AdmitError::DuplicateId)
    );
    assert!(c.admit(&open_http(6, 1, "api.example.com")).is_ok());
}

#[test]
fn duplicate_route_leases_are_rejected() {
    let make = |leases| {
        SessionContext::new(
            SessionId::new([1; 16]).unwrap(),
            Generation::new(1).unwrap(),
            quic(false).negotiate(&quic(false)).unwrap(),
            limits(),
            leases,
        )
    };
    let h = || Endpoint::Http("a.example.com".into());
    assert!(matches!(
        make(vec![lease(1, h(), 1), lease(1, Endpoint::Tcp(port(1)), 1)]),
        Err(AdmitError::DuplicateRoute)
    ));
    assert!(matches!(
        make(vec![lease(1, h(), 1), lease(2, h(), 1)]),
        Err(AdmitError::DuplicateRoute)
    ));
    assert!(
        make(vec![
            lease(1, Endpoint::Tcp(port(1)), 1),
            lease(2, Endpoint::Udp(port(1)), 1)
        ])
        .is_ok()
    );
}

#[test]
fn udp_requires_negotiated_datagrams() {
    let open = Message::AssociationOpen {
        association: aid(1),
        route: rid(3),
        port: port(5353),
    };
    assert_eq!(
        context(false, limits()).admit(&open),
        Err(AdmitError::UdpUnavailable)
    );
    let mut c = context(true, limits());
    assert!(c.admit(&open).unwrap().is_some());
    assert_eq!(c.admit(&open), Err(AdmitError::DuplicateId));
    let wrong = Message::AssociationOpen {
        association: aid(2),
        route: rid(3),
        port: port(5354),
    };
    assert_eq!(c.admit(&wrong), Err(AdmitError::EndpointMismatch));
    let tcp_route = Message::AssociationOpen {
        association: aid(2),
        route: rid(2),
        port: port(2222),
    };
    assert_eq!(c.admit(&tcp_route), Err(AdmitError::EndpointMismatch));
    let close = Message::AssociationClose {
        association: aid(1),
        reason: CloseReason::Normal,
    };
    assert_eq!(c.admit(&close), Ok(None));
    assert_eq!(c.admit(&close), Err(AdmitError::UnknownAssociation));
}

#[test]
fn per_session_open_cap_applies_at_and_one_over() {
    let l = Limits::new(LimitsConfig {
        max_streams_per_session: 2,
        ..LimitsConfig::default()
    })
    .unwrap();
    let mut c = context(true, l);
    assert!(c.admit(&open_http(1, 1, "api.example.com")).is_ok());
    assert!(c.admit(&open_http(2, 1, "api.example.com")).is_ok());
    assert_eq!(
        c.admit(&open_http(3, 1, "api.example.com")),
        Err(AdmitError::StreamLimit)
    );
    let assoc = Message::AssociationOpen {
        association: aid(1),
        route: rid(3),
        port: port(5353),
    };
    assert_eq!(c.admit(&assoc), Err(AdmitError::StreamLimit));
    c.admit(&Message::StreamClose {
        stream: sid(1),
        reason: CloseReason::Normal,
    })
    .unwrap();
    assert!(c.admit(&open_http(3, 1, "api.example.com")).is_ok());
}

#[test]
fn handshake_messages_are_not_valid_once_established() {
    let mut c = context(true, limits());
    assert_eq!(
        c.admit(&Message::Hello {
            capabilities: quic(true)
        }),
        Err(AdmitError::UnexpectedMessage)
    );
    assert_eq!(c.admit(&Message::Ping { nonce: 1 }), Ok(None));
    assert_eq!(
        c.admit(&Message::Close {
            reason: CloseReason::Normal
        }),
        Ok(None)
    );
}

// ---- secrecy ----

#[test]
fn debug_and_error_output_never_contain_peer_strings_or_viewer_addresses() {
    const MARK: &str = "SECRETMARK";
    // peer-supplied marker inside an invalid host, an unknown mandatory tag and a
    // malformed field
    let bad_host = open_payload(1, &[field(0x06, MARK.as_bytes())]);
    let bad_utf8 = open_payload(1, &[field(0x06, &[MARK.as_bytes(), &[0xFF]].concat())]);
    let unknown = [field(0x7E, MARK.as_bytes())].concat();
    let mut outputs = Vec::new();
    for (kind, payload) in [
        (STREAM_OPEN, bad_host),
        (STREAM_OPEN, bad_utf8),
        (PING, unknown),
    ] {
        let e = decode_frame(&frame(WIRE_VERSION, kind, &payload), &limits()).unwrap_err();
        outputs.push(format!("{e:?} {e}"));
    }
    let viewer = Viewer::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)));
    let open = Message::StreamOpen(StreamOpen {
        stream: sid(1),
        route: rid(1),
        target: OpenTarget::Tcp { port: port(1) },
        viewer: Some(viewer),
    });
    outputs.push(format!("{open:?} {viewer:?}"));
    let mut c = context(true, limits());
    let e = c.admit(&open_http(1, 99, MARK)).unwrap_err();
    outputs.push(format!("{e:?} {e} {c:?}"));
    let m = open_http(1, 1, MARK);
    outputs.push(format!("{:?}", encode_frame(&m, &limits()).unwrap_err()));
    for out in &outputs {
        assert!(!out.contains(MARK), "{out}");
        assert!(!out.contains("203.0.113.77"), "{out}");
    }
    // Message debug of a legitimate stream open redacts the viewer, and the context
    // carries no frame-supplied identity.
    assert!(outputs[3].contains("<redacted>"));
}
