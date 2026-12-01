const TEST_CFG: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../configs/wispd.test.toml");

#[test]
fn test_wispd_toml_parses_and_validates() {
    let raw = std::fs::read_to_string(TEST_CFG).expect("read test config");
    let parsed = wisp_config::parse_toml(&raw, TEST_CFG).expect("test config must parse");
    let options = wisp_config::build_wisp_wt_options(&parsed);
    options
        .validate()
        .expect("test config must pass validate()");
    assert!(options.websocket.enabled);
    assert_eq!(options.websocket.port, 6001);
}
