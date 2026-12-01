/// The option fields typed [`crate::Limit`] in the TOML, by their JSON
/// (camelCase) names. [`crate::WispServerOptions`] stores them as `u64` with
/// `u64::MAX` meaning no cap, which JSON callers spell `-1`, as TOML does.
pub const LIMIT_OPTION_FIELDS: &[&str] = &[
    "maxDnsResolutionsPerIpPerMinute",
    "maxDnsResolutionsPerMinute",
    "maxUniqueHostnamesPerIpPerMinute",
    "maxConnectionStartsPerIpPerMinute",
    "maxConnectionStartsPerMinute",
    "maxTcpStreamOpensPerConnectionPerMinute",
    "maxTcpStreamOpensPerIpPerMinute",
    "maxTcpBytesPerConnectionPerSecond",
    "maxTcpBytesPerIpPerSecond",
    "maxDatagramsPerConnectionPerSecond",
    "maxDatagramBytesPerConnectionPerSecond",
    "maxDatagramsPerIpPerSecond",
    "maxDatagramBytesPerIpPerSecond",
    "maxControlMessagesPerConnectionPerMinute",
    "maxControlMessagesPerIpPerMinute",
    "maxBinaryPacketsPerConnectionPerMinute",
];

/// In serialized [`crate::WispServerOptions`], report the no-cap sentinel of
/// each [`LIMIT_OPTION_FIELDS`] entry as `-1`.
pub fn unlimited_to_minus_one(options: &mut serde_json::Value) {
    let Some(fields) = options.as_object_mut() else {
        return;
    };
    for name in LIMIT_OPTION_FIELDS {
        if let Some(field) = fields.get_mut(*name) {
            if field.as_u64() == Some(u64::MAX) {
                *field = serde_json::Value::from(-1);
            }
        }
    }
}

/// In a JSON patch of [`crate::WispServerOptions`], turn `-1` into the no-cap
/// sentinel for each [`LIMIT_OPTION_FIELDS`] entry and leave every other field
/// alone.
pub fn minus_one_to_unlimited(patch: &mut serde_json::Value) {
    let Some(fields) = patch.as_object_mut() else {
        return;
    };
    for name in LIMIT_OPTION_FIELDS {
        if let Some(field) = fields.get_mut(*name) {
            if field.as_i64() == Some(-1) || field.as_f64() == Some(-1.0) {
                *field = serde_json::Value::from(u64::MAX);
            }
        }
    }
}
