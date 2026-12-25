//! Go-compatible `h2Params` decoding and Chromium HTTP/2 defaults.
//!
//! Xray-core v26.12.22 parses `h2Params` at dial time into
//! `net/http.HTTP2Config` and merges it into `common/http2`'s Chromium HTTP/2
//! client configuration. Config checking only requires the outer JSON to be
//! valid, so this decoder runs on the H2 (or auto) dial and returns the error
//! Go reports from `parseH2Params`.

use std::fmt;
use std::time::Duration;

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use thiserror::Error;

pub(crate) const CHROMIUM_STREAM_WINDOW: u32 = 6 << 20;
pub(crate) const CHROMIUM_CONNECTION_WINDOW: u32 = 15 << 20;
pub(crate) const CHROMIUM_READ_FRAME_SIZE: u32 = 16 << 10;
pub(crate) const CHROMIUM_DECODER_TABLE_SIZE: u32 = 64 << 10;
pub(crate) const CHROMIUM_ENCODER_TABLE_SIZE: u32 = 4 << 10;
pub(crate) const CHROMIUM_MAX_HEADER_LIST_SIZE: u32 = 256 << 10;
pub(crate) const H2_PING_TIMEOUT_DEFAULT: Duration = Duration::from_secs(15);
const DEFAULT_MAX_READ_FRAME_SIZE: u32 = 1 << 20;
const MAX_READ_FRAME_SIZE: u32 = (1 << 24) - 1;

#[derive(Debug, Error, PartialEq, Eq)]
#[error("failed to parse HTTP2Config: {0}")]
pub(crate) struct H2ParamsError(String);

/// Effective HTTP/2 client parameters after Xray-core v26.12.22's Go
/// `HTTP2Config` merge and Chromium defaults. Zero-valued JSON fields behave
/// exactly as Go's `fillNetHTTPConfig` followed by `setChromiumDefaults` and
/// `setConfigDefaults`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct H2ClientParams {
    pub max_decoder_header_table_size: u32,
    pub max_encoder_header_table_size: u32,
    pub max_read_frame_size: u32,
    pub max_stream_window: u32,
    pub max_connection_window: u32,
    pub strict_max_concurrent_requests: bool,
    /// `None` leaves XHTTP/xmux's read-idle interval alone.
    pub send_ping_timeout: Option<Duration>,
    pub ping_timeout: Duration,
    /// `None` disables the write timeout; zero times out immediately.
    pub write_byte_timeout: Option<Duration>,
    /// A valid explicit `MaxReceiveBufferPerStream` was configured.
    pub explicit_stream_window: bool,
    /// A valid explicit `MaxReceiveBufferPerConnection` was configured.
    pub explicit_connection_window: bool,
    /// Chromium `refundOnArrival` connection-credit behavior (true when the
    /// connection window came from Chromium defaults).
    pub refund_on_arrival: bool,
}

impl Default for H2ClientParams {
    fn default() -> Self {
        Self {
            max_decoder_header_table_size: CHROMIUM_DECODER_TABLE_SIZE,
            max_encoder_header_table_size: CHROMIUM_ENCODER_TABLE_SIZE,
            max_read_frame_size: CHROMIUM_READ_FRAME_SIZE,
            max_stream_window: CHROMIUM_STREAM_WINDOW,
            max_connection_window: CHROMIUM_CONNECTION_WINDOW,
            strict_max_concurrent_requests: false,
            send_ping_timeout: None,
            ping_timeout: H2_PING_TIMEOUT_DEFAULT,
            write_byte_timeout: None,
            explicit_stream_window: false,
            explicit_connection_window: false,
            refund_on_arrival: false,
        }
    }
}

#[derive(Default)]
struct RawH2Params {
    strict_max_concurrent_requests: Option<bool>,
    max_decoder_header_table_size: Option<i64>,
    max_encoder_header_table_size: Option<i64>,
    max_read_frame_size: Option<i64>,
    max_receive_buffer_per_connection: Option<i64>,
    max_receive_buffer_per_stream: Option<i64>,
    send_ping_timeout: Option<i64>,
    ping_timeout: Option<i64>,
    write_byte_timeout: Option<i64>,
}

struct Decoded(RawH2Params);

#[derive(Clone, Copy)]
enum H2Field {
    MaxConcurrentStreams,
    StrictMaxConcurrentRequests,
    MaxDecoderHeaderTableSize,
    MaxEncoderHeaderTableSize,
    MaxReadFrameSize,
    MaxReceiveBufferPerConnection,
    MaxReceiveBufferPerStream,
    SendPingTimeout,
    PingTimeout,
    WriteByteTimeout,
    PermitProhibitedCipherSuites,
    CountError,
}

const GO_FIELDS: &[(&str, H2Field)] = &[
    ("MaxConcurrentStreams", H2Field::MaxConcurrentStreams),
    (
        "StrictMaxConcurrentRequests",
        H2Field::StrictMaxConcurrentRequests,
    ),
    (
        "MaxDecoderHeaderTableSize",
        H2Field::MaxDecoderHeaderTableSize,
    ),
    (
        "MaxEncoderHeaderTableSize",
        H2Field::MaxEncoderHeaderTableSize,
    ),
    ("MaxReadFrameSize", H2Field::MaxReadFrameSize),
    (
        "MaxReceiveBufferPerConnection",
        H2Field::MaxReceiveBufferPerConnection,
    ),
    (
        "MaxReceiveBufferPerStream",
        H2Field::MaxReceiveBufferPerStream,
    ),
    ("SendPingTimeout", H2Field::SendPingTimeout),
    ("PingTimeout", H2Field::PingTimeout),
    ("WriteByteTimeout", H2Field::WriteByteTimeout),
    (
        "PermitProhibitedCipherSuites",
        H2Field::PermitProhibitedCipherSuites,
    ),
    ("CountError", H2Field::CountError),
];

fn go_field(key: &str) -> Option<H2Field> {
    GO_FIELDS.iter().find_map(|(name, field)| {
        (key == *name || key.eq_ignore_ascii_case(name)).then_some(*field)
    })
}

struct DecodedVisitor;

impl<'de> Visitor<'de> for DecodedVisitor {
    type Value = Decoded;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an http.HTTP2Config JSON object or null")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Decoded(RawH2Params::default()))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Decoded(RawH2Params::default()))
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom(
            "json: cannot unmarshal bool into Go value of type http.HTTP2Config",
        ))
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom(
            "json: cannot unmarshal number into Go value of type http.HTTP2Config",
        ))
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom(
            "json: cannot unmarshal number into Go value of type http.HTTP2Config",
        ))
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom(
            "json: cannot unmarshal number into Go value of type http.HTTP2Config",
        ))
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom(
            "json: cannot unmarshal string into Go value of type http.HTTP2Config",
        ))
    }

    fn visit_string<E>(self, _value: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom(
            "json: cannot unmarshal string into Go value of type http.HTTP2Config",
        ))
    }

    fn visit_seq<A>(self, mut _sequence: A) -> Result<Self::Value, A::Error>
    where
        A: de::SeqAccess<'de>,
    {
        Err(de::Error::custom(
            "json: cannot unmarshal array into Go value of type http.HTTP2Config",
        ))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut parsed = RawH2Params::default();
        while let Some(key) = map.next_key::<String>()? {
            let value: Value = map.next_value()?;
            if value.is_null() {
                continue;
            }
            let Some(field) = go_field(&key) else {
                continue;
            };
            match field {
                H2Field::MaxConcurrentStreams => {
                    let _ = expect_int("MaxConcurrentStreams", &value, "int")
                        .map_err(de::Error::custom)?;
                }
                H2Field::StrictMaxConcurrentRequests => {
                    parsed.strict_max_concurrent_requests = Some(
                        expect_bool("StrictMaxConcurrentRequests", &value)
                            .map_err(de::Error::custom)?,
                    );
                }
                H2Field::MaxDecoderHeaderTableSize => {
                    parsed.max_decoder_header_table_size = Some(
                        expect_int("MaxDecoderHeaderTableSize", &value, "int")
                            .map_err(de::Error::custom)?,
                    );
                }
                H2Field::MaxEncoderHeaderTableSize => {
                    parsed.max_encoder_header_table_size = Some(
                        expect_int("MaxEncoderHeaderTableSize", &value, "int")
                            .map_err(de::Error::custom)?,
                    );
                }
                H2Field::MaxReadFrameSize => {
                    parsed.max_read_frame_size = Some(
                        expect_int("MaxReadFrameSize", &value, "int").map_err(de::Error::custom)?,
                    );
                }
                H2Field::MaxReceiveBufferPerConnection => {
                    parsed.max_receive_buffer_per_connection = Some(
                        expect_int("MaxReceiveBufferPerConnection", &value, "int")
                            .map_err(de::Error::custom)?,
                    );
                }
                H2Field::MaxReceiveBufferPerStream => {
                    parsed.max_receive_buffer_per_stream = Some(
                        expect_int("MaxReceiveBufferPerStream", &value, "int")
                            .map_err(de::Error::custom)?,
                    );
                }
                H2Field::SendPingTimeout => {
                    parsed.send_ping_timeout = Some(
                        expect_int("SendPingTimeout", &value, "time.Duration")
                            .map_err(de::Error::custom)?,
                    );
                }
                H2Field::PingTimeout => {
                    parsed.ping_timeout = Some(
                        expect_int("PingTimeout", &value, "time.Duration")
                            .map_err(de::Error::custom)?,
                    );
                }
                H2Field::WriteByteTimeout => {
                    parsed.write_byte_timeout = Some(
                        expect_int("WriteByteTimeout", &value, "time.Duration")
                            .map_err(de::Error::custom)?,
                    );
                }
                H2Field::PermitProhibitedCipherSuites => {
                    let _ = expect_bool("PermitProhibitedCipherSuites", &value)
                        .map_err(de::Error::custom)?;
                }
                H2Field::CountError => {
                    return Err(de::Error::custom(type_error_message(
                        "CountError",
                        &value,
                        "func(string)",
                    )));
                }
            }
        }
        Ok(Decoded(parsed))
    }
}

impl<'de> Deserialize<'de> for Decoded {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(DecodedVisitor)
    }
}

pub(crate) fn decode_h2_params(raw: &str) -> Result<H2ClientParams, H2ParamsError> {
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    let decoded = Decoded::deserialize(&mut deserializer).map_err(|error| {
        H2ParamsError(
            error
                .to_string()
                .split(" at line ")
                .next()
                .unwrap_or_default()
                .to_owned(),
        )
    })?;
    deserializer
        .end()
        .map_err(|error| H2ParamsError(error.to_string()))?;
    Ok(effective_params(decoded.0))
}

fn effective_params(raw: RawH2Params) -> H2ClientParams {
    let decoder = merge_u32(raw.max_decoder_header_table_size, 0);
    let max_decoder_header_table_size = if decoder == 0 {
        CHROMIUM_DECODER_TABLE_SIZE
    } else {
        decoder
    };

    let encoder = merge_u32(raw.max_encoder_header_table_size, 0);
    let max_encoder_header_table_size = if encoder == 0 {
        CHROMIUM_ENCODER_TABLE_SIZE
    } else {
        encoder
    };

    let frame = merge_u32(raw.max_read_frame_size, 0);
    let frame = if frame == 0 {
        CHROMIUM_READ_FRAME_SIZE
    } else {
        frame
    };
    let max_read_frame_size = if (CHROMIUM_READ_FRAME_SIZE..=MAX_READ_FRAME_SIZE).contains(&frame) {
        frame
    } else {
        DEFAULT_MAX_READ_FRAME_SIZE
    };

    let stream = merge_i32(raw.max_receive_buffer_per_stream, 0);
    let max_stream_window = if stream < 1 {
        CHROMIUM_STREAM_WINDOW
    } else {
        stream as u32
    };

    let connection = merge_i32(raw.max_receive_buffer_per_connection, 0);
    let max_connection_window = if connection < 65_535 {
        CHROMIUM_CONNECTION_WINDOW
    } else {
        connection as u32
    };

    let send_ping_timeout = raw
        .send_ping_timeout
        .filter(|nanos| *nanos != 0)
        .map(go_duration);

    let ping_timeout = raw
        .ping_timeout
        .filter(|nanos| *nanos > 0)
        .map_or(H2_PING_TIMEOUT_DEFAULT, go_duration);

    let write_byte_timeout = raw
        .write_byte_timeout
        .filter(|nanos| *nanos != 0)
        .map(go_duration);

    H2ClientParams {
        max_decoder_header_table_size,
        max_encoder_header_table_size,
        max_read_frame_size,
        max_stream_window,
        max_connection_window,
        strict_max_concurrent_requests: raw.strict_max_concurrent_requests.unwrap_or(false),
        send_ping_timeout,
        ping_timeout,
        write_byte_timeout,
        explicit_stream_window: stream >= 1,
        explicit_connection_window: connection >= 65_535,
        refund_on_arrival: connection < 65_535,
    }
}

fn merge_u32(raw: Option<i64>, initial: u32) -> u32 {
    match raw {
        Some(0) | None => initial,
        Some(value) => value as u32,
    }
}

fn merge_i32(raw: Option<i64>, initial: i32) -> i32 {
    match raw {
        Some(0) | None => initial,
        Some(value) => value as i32,
    }
}

fn go_duration(nanos: i64) -> Duration {
    if nanos <= 0 {
        Duration::ZERO
    } else {
        Duration::from_nanos(nanos as u64)
    }
}

fn expect_bool(name: &str, value: &Value) -> Result<bool, String> {
    match value {
        Value::Bool(value) => Ok(*value),
        _ => Err(type_error_message(name, value, "bool")),
    }
}

fn expect_int(name: &str, value: &Value, go_type: &str) -> Result<i64, String> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .ok_or_else(|| type_error_message(name, value, go_type)),
        _ => Err(type_error_message(name, value, go_type)),
    }
}

fn type_error_message(field: &str, value: &Value, go_type: &str) -> String {
    let kind = go_kind(value);
    let value = if let Value::Number(number) = value {
        format!(" {number}")
    } else {
        String::new()
    };
    format!(
        "json: cannot unmarshal {kind}{value} into Go struct field HTTP2Config.{field} of type {go_type}"
    )
}

fn go_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_chromiums_v26_12_22_settings() {
        let params = decode_h2_params("null").unwrap();
        assert_eq!(
            params,
            H2ClientParams {
                refund_on_arrival: true,
                ..H2ClientParams::default()
            }
        );
        assert_eq!(params.max_decoder_header_table_size, 64 << 10);
        assert_eq!(params.max_encoder_header_table_size, 4 << 10);
        assert_eq!(params.max_read_frame_size, 16 << 10);
        assert_eq!(params.max_stream_window, 6 << 20);
        assert_eq!(params.max_connection_window, 15 << 20);
        assert_eq!(params.ping_timeout, Duration::from_secs(15));
        assert_eq!(params.send_ping_timeout, None);
        assert_eq!(params.write_byte_timeout, None);
        assert!(!params.strict_max_concurrent_requests);
        let explicit = decode_h2_params(r#"{"MaxReceiveBufferPerConnection":65535}"#).unwrap();
        assert!(!explicit.refund_on_arrival);
        assert_eq!(explicit.max_connection_window, 65535);
        let small = decode_h2_params(r#"{"MaxReceiveBufferPerConnection":60000}"#).unwrap();
        assert!(small.refund_on_arrival);
        assert_eq!(small.max_connection_window, 15 << 20);
    }

    #[test]
    fn go_field_folding_unknown_fields_and_null_values_match_encoding_json() {
        let params = decode_h2_params(
            r#"{
                "maxconcurrentstreams": 50,
                "MAXRECEIVEBUFFERPERSTREAM": 2097152,
                "MaxReceiveBufferPerConnection": null,
                "StrictMaxConcurrentRequests": true,
                "UnknownField": {"anything": [1, 2]},
                "PingTimeout": 5000000000,
                "PermitProhibitedCipherSuites": true,
                "CountError": null
            }"#,
        )
        .unwrap();
        assert_eq!(params.max_stream_window, 2 << 20);
        assert_eq!(params.max_connection_window, 15 << 20);
        assert!(params.strict_max_concurrent_requests);
        assert_eq!(params.ping_timeout, Duration::from_secs(5));
        assert!(params.explicit_stream_window);
        assert!(!params.explicit_connection_window);
    }

    #[test]
    fn merge_defaults_follow_gos_wrapping_and_chromium_fallbacks() {
        let params = decode_h2_params(
            r#"{
                "MaxDecoderHeaderTableSize": 0,
                "MaxEncoderHeaderTableSize": -1,
                "MaxReadFrameSize": 1000,
                "MaxReceiveBufferPerStream": -1,
                "MaxReceiveBufferPerConnection": 32768,
                "SendPingTimeout": -5,
                "PingTimeout": 0,
                "WriteByteTimeout": 7000000000
            }"#,
        )
        .unwrap();
        assert_eq!(params.max_decoder_header_table_size, 64 << 10);
        assert_eq!(params.max_encoder_header_table_size, u32::MAX);
        assert_eq!(params.max_read_frame_size, 1 << 20);
        assert_eq!(params.max_stream_window, 6 << 20);
        assert_eq!(params.max_connection_window, 15 << 20);
        assert_eq!(params.send_ping_timeout, Some(Duration::ZERO));
        assert_eq!(params.ping_timeout, Duration::from_secs(15));
        assert_eq!(params.write_byte_timeout, Some(Duration::from_secs(7)));
        assert!(!params.explicit_stream_window);

        let small = decode_h2_params(r#"{"MaxReadFrameSize": 16384}"#).unwrap();
        assert_eq!(small.max_read_frame_size, 16 << 10);
        let large = decode_h2_params(r#"{"MaxReadFrameSize": 16777215}"#).unwrap();
        assert_eq!(large.max_read_frame_size, 16_777_215);
        let too_large = decode_h2_params(r#"{"MaxReadFrameSize": 16777216}"#).unwrap();
        assert_eq!(too_large.max_read_frame_size, 1 << 20);
        let connection = decode_h2_params(r#"{"MaxReceiveBufferPerConnection": 1048576}"#).unwrap();
        assert_eq!(connection.max_connection_window, 1 << 20);
        assert!(connection.explicit_connection_window);
    }

    #[test]
    fn wrong_types_and_overflow_fail_like_go_json() {
        for (raw, field, go_type) in [
            (
                r#"{"MaxConcurrentStreams": "10"}"#,
                "MaxConcurrentStreams",
                "int",
            ),
            (r#"{"MaxReadFrameSize": 1.5}"#, "MaxReadFrameSize", "int"),
            (
                r#"{"MaxReceiveBufferPerStream": 9223372036854775808}"#,
                "MaxReceiveBufferPerStream",
                "int",
            ),
            (
                r#"{"StrictMaxConcurrentRequests": 1}"#,
                "StrictMaxConcurrentRequests",
                "bool",
            ),
            (r#"{"PingTimeout": "15s"}"#, "PingTimeout", "time.Duration"),
            (r#"{"CountError": true}"#, "CountError", "func(string)"),
        ] {
            let error = decode_h2_params(raw).unwrap_err();
            let message = error.to_string();
            assert!(
                message.starts_with("failed to parse HTTP2Config: json: cannot unmarshal"),
                "{message}"
            );
            assert!(
                message.contains(&format!("HTTP2Config.{field} of type {go_type}")),
                "{message}"
            );
        }
        for raw in ["[]", "5", "\"x\"", "true"] {
            assert!(decode_h2_params(raw)
                .unwrap_err()
                .to_string()
                .contains("into Go value of type http.HTTP2Config"));
        }
    }

    #[test]
    fn duplicate_keys_are_processed_in_go_order() {
        let error = decode_h2_params(r#"{"CountError":false,"CountError":null}"#).unwrap_err();
        assert!(error
            .to_string()
            .contains("HTTP2Config.CountError of type func(string)"));
        let params = decode_h2_params(
            r#"{"MaxReadFrameSize":32768,"MaxReadFrameSize":65536,"StrictMaxConcurrentRequests":true,"strictmaxconcurrentrequests":false}"#,
        )
        .unwrap();
        assert_eq!(params.max_read_frame_size, 65536);
        assert!(!params.strict_max_concurrent_requests);
    }
}
