use crate::policy::{host_matches, is_private};
use crate::*;
use std::net::IpAddr;
use std::sync::Arc;
use wisp_config::WispServerOptions;

fn policy(edit: impl FnOnce(&mut WispServerOptions)) -> HostPolicy {
    let mut o = WispServerOptions::default();
    edit(&mut o);
    HostPolicy::from_options(&o)
}

#[test]
fn tunnel_flows_need_no_allow_direct_ip() {
    let p = policy(|_| {});
    assert!(!p.allow_direct_ip);
    assert!(p
        .check_addr_port("1.1.1.1".parse().unwrap(), 443, false)
        .is_ok());
    assert!(matches!(
        p.check_addr_port("1.1.1.1".parse().unwrap(), 22, false),
        Err(ProxyError::PortBlocked(22))
    ));
    assert!(matches!(
        p.check_addr_port("1.1.1.1".parse().unwrap(), 0, true),
        Err(ProxyError::PortBlocked(0))
    ));
}

#[test]
fn tunnel_flows_keep_the_address_gates() {
    let p = policy(|o| o.ip_blacklist = Some(vec!["9.9.9.0/24".to_owned()]));
    assert!(matches!(
        p.check_addr_port("10.0.0.1".parse().unwrap(), 443, false),
        Err(ProxyError::PrivateBlocked(_))
    ));
    assert!(matches!(
        p.check_addr_port("127.0.0.1".parse().unwrap(), 443, false),
        Err(ProxyError::LoopbackBlocked(_))
    ));
    assert!(matches!(
        p.check_addr_port("169.254.169.254".parse().unwrap(), 80, false),
        Err(ProxyError::PrivateBlocked(_))
    ));
    assert!(matches!(
        p.check_addr_port("9.9.9.9".parse().unwrap(), 443, false),
        Err(ProxyError::HostBlocked(_))
    ));
}

#[test]
fn tunnel_udp_follows_its_own_port_list_and_host_rules_widen_tcp() {
    let p = policy(|o| {
        o.udp_port_whitelist = Some(vec![443]);
        o.host_port_whitelist = Some(vec![wisp_config::HostPortRule {
            host: "8.8.8.0/24".to_owned(),
            port: 53,
        }]);
    });
    assert!(p
        .check_addr_port("1.1.1.1".parse().unwrap(), 443, true)
        .is_ok());
    assert!(p
        .check_addr_port("8.8.8.8".parse().unwrap(), 53, true)
        .is_err());
    assert!(p
        .check_addr_port("8.8.8.8".parse().unwrap(), 53, false)
        .is_ok());
    assert!(p
        .check_addr_port("8.8.4.4".parse().unwrap(), 53, false)
        .is_err());
}

#[test]
fn host_pattern_matches_wildcard() {
    assert!(host_matches("api.example.com", "*.example.com"));
    assert!(host_matches("example.com", "*.example.com"));
    assert!(!host_matches("evil.com", "*.example.com"));
    assert!(!host_matches("notexample.com", "*.example.com"));
    assert!(host_matches("example.com", "example.com"));
}

#[test]
fn private_ip_classification() {
    assert!(is_private("10.0.0.1".parse().unwrap()));
    assert!(is_private("192.168.0.1".parse().unwrap()));
    assert!(is_private("::ffff:10.0.0.1".parse().unwrap()));
    assert!(is_private("::ffff:169.254.0.1".parse().unwrap()));
    assert!(is_private("fc00::1".parse().unwrap()));
    assert!(is_private("fe80::1".parse().unwrap()));
    assert!(!is_private("8.8.8.8".parse().unwrap()));
    assert!(!is_private("::ffff:8.8.8.8".parse().unwrap()));
    assert!(is_private("2001:db8::1".parse().unwrap()));
}

#[test]
fn policy_blocks_port_and_host() {
    let p = policy(|o| o.domain_blacklist = Some(vec!["bad.example".to_owned()]));
    assert!(p.check("good.example", 443).is_ok());
    assert!(matches!(
        p.check("bad.example", 443),
        Err(ProxyError::HostBlocked(_))
    ));
    assert!(matches!(
        p.check("good.example", 22),
        Err(ProxyError::PortBlocked(22))
    ));
    assert!(matches!(
        p.check("1.2.3.4", 80),
        Err(ProxyError::HostBlocked(_))
    ));
}

#[test]
fn domain_policy_does_not_enable_direct_ip() {
    let p = policy(|o| {
        o.domain_blacklist = Some(vec!["evil.example".to_owned()]);
        o.port_whitelist = Some(vec![80]);
    });
    assert!(p.check("8.8.8.8", 80).is_err());
}

#[test]
fn whitelist_enforced_when_set() {
    let p = policy(|o| {
        o.domain_whitelist = Some(vec!["*.allowed.example".to_owned()]);
        o.port_whitelist = None;
        o.allow_direct_ip = true;
    });
    assert!(p.check("api.allowed.example", 80).is_ok());
    assert!(matches!(
        p.check("other.example", 80),
        Err(ProxyError::DomainNotWhitelisted(_))
    ));
}

#[test]
fn policy_blocks_ipv4_mapped_ipv6_loopback_and_private() {
    let p = policy(|o| {
        o.port_whitelist = Some(vec![80]);
        o.allow_direct_ip = true;
    });
    assert!(matches!(
        p.check("::ffff:127.0.0.1", 80),
        Err(ProxyError::LoopbackBlocked(_))
    ));
    assert!(matches!(
        p.check("::ffff:10.0.0.1", 80),
        Err(ProxyError::PrivateBlocked(_))
    ));
    assert!(p.check("::ffff:8.8.8.8", 80).is_ok());
}

#[test]
fn ip_allowlist_supports_cidr() {
    let p = policy(|o| {
        o.ip_whitelist = Some(vec!["8.8.8.0/24".to_owned()]);
        o.allow_direct_ip = true;
    });
    assert!(p.check("8.8.8.8", 443).is_ok());
    assert!(matches!(
        p.check("1.1.1.1", 443),
        Err(ProxyError::HostBlocked(_))
    ));
}

#[test]
fn ip_blacklist_supports_ipv6_cidr() {
    let p = policy(|o| {
        o.ip_blacklist = Some(vec!["2001:db8::/32".to_owned()]);
        o.allow_direct_ip = true;
    });
    assert!(matches!(
        p.check("2001:db8::1", 443),
        Err(ProxyError::HostBlocked(_))
    ));
}

#[tokio::test]
async fn destination_resolver_checks_literal_ip_before_connect() {
    let mut opts = WispServerOptions {
        allow_direct_ip: true,
        ..WispServerOptions::default()
    };
    let resolver = DestinationResolver::from_options(&opts).unwrap();
    assert!(matches!(
        resolver.resolve("127.0.0.1", 443).await,
        Err(ProxyError::LoopbackBlocked(_))
    ));

    opts.allow_private_ips = true;
    opts.allow_loopback_ips = true;
    let resolver = DestinationResolver::from_options(&opts).unwrap();
    assert_eq!(
        resolver.resolve("127.0.0.1", 443).await.unwrap(),
        vec!["127.0.0.1:443".parse().unwrap()]
    );
}

#[test]
fn trailing_dot_and_case_do_not_bypass_domain_lists() {
    let p = policy(|o| {
        o.domain_blacklist = Some(vec![
            "Blocked.Example.".to_owned(),
            "*.wild.example".to_owned(),
        ])
    });
    for host in [
        "blocked.example.",
        "BLOCKED.example",
        " blocked.example ",
        "a.wild.example.",
        "wild.example.",
    ] {
        assert!(
            matches!(p.check(host, 443), Err(ProxyError::HostBlocked(_))),
            "{host:?} must be blocked"
        );
    }
    assert!(p.check("fine.example.", 443).is_ok());
    assert_eq!(
        p.check_host("Fine.Example.", 443).unwrap(),
        NormalizedHost::Name("fine.example".to_owned())
    );

    let p = policy(|o| o.domain_whitelist = Some(vec!["*.allowed.example".to_owned()]));
    assert!(p.check("api.allowed.example.", 443).is_ok());
    assert!(matches!(
        p.check("notallowed.example", 443),
        Err(ProxyError::DomainNotWhitelisted(_))
    ));
}

#[test]
fn empty_labels_and_junk_hosts_are_rejected() {
    let p = policy(|_| {});
    for host in [
        "",
        ".",
        "a..example",
        "example.com..",
        "evil.com\r\nX: y",
        "a b.example",
        "victim:25",
        "user@host.example",
        "a/b.example",
        "fe80::1%en0",
    ] {
        assert!(
            matches!(p.check(host, 443), Err(ProxyError::InvalidHost)),
            "{host:?} must be rejected"
        );
    }
}

#[test]
fn numeric_ipv4_aliases_never_count_as_names() {
    let p = policy(|o| o.allow_direct_ip = false);
    for host in [
        "16843009",
        "0x01010101",
        "0X01010101",
        "1.1.1",
        "1.65793",
        "0177.0.0.1",
        "1.1.1.1.",
        "8.8.8.010",
        "foo.0x1",
        "foo.123",
    ] {
        assert!(
            matches!(p.check(host, 443), Err(ProxyError::InvalidHost)),
            "{host:?} must be rejected"
        );
    }
    for host in [
        "1.1.1.1",
        "[2606:4700::1111]",
        "2606:4700::1111",
        "[::ffff:1.1.1.1]",
    ] {
        assert!(
            matches!(p.check(host, 443), Err(ProxyError::HostBlocked(_))),
            "{host:?} is a literal and direct IPs are off"
        );
    }
    assert!(p.check("1e100.net", 443).is_ok());
    assert!(p.check("123.example", 443).is_ok());
}

#[test]
fn bracketed_ipv6_is_checked_as_an_address() {
    let p = policy(|o| o.allow_direct_ip = true);
    assert!(matches!(
        p.check("[::1]", 443),
        Err(ProxyError::LoopbackBlocked(_))
    ));
    assert!(matches!(
        p.check("[::ffff:10.0.0.1]", 443),
        Err(ProxyError::PrivateBlocked(_))
    ));
    assert_eq!(
        p.check_host("[2606:4700::1111]", 443).unwrap(),
        NormalizedHost::Ip("2606:4700::1111".parse().unwrap())
    );
}

#[test]
fn own_and_unspecified_addresses_follow_the_loopback_switch() {
    let p = policy(|o| {
        o.allow_direct_ip = true;
        o.allow_private_ips = true;
    });
    for ip in ["0.0.0.0", "::", "::ffff:0.0.0.0"] {
        assert!(
            p.check_ip(ip.parse().unwrap()).is_err(),
            "{ip} reaches local listeners"
        );
    }
    let local = local_addrs_for_test();
    for ip in &local {
        assert!(p.check_ip(*ip).is_err(), "{ip} is this host");
    }
    let open = policy(|o| {
        o.allow_direct_ip = true;
        o.allow_private_ips = true;
        o.allow_loopback_ips = true;
    });
    for ip in &local {
        assert!(open.check_ip(*ip).is_ok());
    }
}

fn local_addrs_for_test() -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = ["127.0.0.1", "::1"]
        .iter()
        .map(|ip| ip.parse().unwrap())
        .filter(|ip| local_addrs::is_local_address(*ip))
        .collect();
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("192.0.2.1:9").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                if local_addrs::is_local_address(addr.ip()) {
                    out.push(addr.ip());
                }
            }
        }
    }
    out
}

#[test]
fn explicit_empty_whitelists_admit_nothing() {
    let p = policy(|o| {
        o.port_whitelist = Some(vec![]);
    });
    assert!(matches!(
        p.check("a.example", 443),
        Err(ProxyError::PortBlocked(443))
    ));
    let p = policy(|o| o.domain_whitelist = Some(vec![]));
    assert!(matches!(
        p.check("a.example", 443),
        Err(ProxyError::DomainNotWhitelisted(_))
    ));
    let p = policy(|o| o.ip_whitelist = Some(vec![]));
    assert!(p.check_ip("8.8.8.8".parse().unwrap()).is_err());
    let p = policy(|o| o.port_whitelist = None);
    assert!(p.check("a.example", 22).is_ok());
}

#[test]
fn udp_port_whitelist_limits_udp_only() {
    let p = policy(|o| {
        o.port_whitelist = Some(vec![80, 443]);
        o.udp_port_whitelist = Some(vec![443]);
        o.host_port_whitelist = Some(vec![wisp_config::HostPortRule {
            host: "game.example".to_owned(),
            port: 13002,
        }]);
    });
    assert!(p.check_udp_host("a.example", 443).is_ok());
    assert!(matches!(
        p.check_udp_host("a.example", 80),
        Err(ProxyError::PortBlocked(80))
    ));
    assert!(p.check_host("a.example", 80).is_ok());
    assert!(p.check_host("game.example", 13002).is_ok());
    assert!(p.check_udp_host("game.example", 13002).is_err());

    let p = policy(|o| {
        o.host_port_whitelist = Some(vec![wisp_config::HostPortRule {
            host: "game.example".to_owned(),
            port: 13002,
        }]);
    });
    assert!(p.check_udp_host("a.example", 80).is_ok());
    assert!(p.check_udp_host("game.example.", 13002).is_ok());
    assert!(p.check_udp_host("a.example", 53).is_err());
}

#[test]
fn host_port_ranges_cover_every_address_inside() {
    let p = policy(|o| {
        o.port_whitelist = Some(vec![80, 443]);
        o.host_port_whitelist = Some(vec![wisp_config::HostPortRule {
            host: "162.254.192.0/21".to_owned(),
            port: 27017,
        }]);
    });
    assert!(p.check_host("162.254.193.47", 27017).is_ok());
    assert!(p.check_host("162.254.199.255", 27017).is_ok());
    assert!(p.check_host("::ffff:162.254.193.47", 27017).is_ok());
    assert!(matches!(
        p.check_host("162.254.200.1", 27017),
        Err(ProxyError::PortBlocked(27017))
    ));
    assert!(matches!(
        p.check_host("162.254.193.47", 27018),
        Err(ProxyError::PortBlocked(27018))
    ));
    assert!(matches!(
        p.check_host("162.254.193.47", 443),
        Err(ProxyError::HostBlocked(_))
    ));
    let cm: NormalizedHost = p.check_host("162.254.193.47", 27017).unwrap();
    assert!(p.admitted_only_by_host_rule(&cm, 27017));
    assert!(matches!(
        p.check_host("cm.example", 27017),
        Err(ProxyError::PortBlocked(27017))
    ));
    let p = policy(|o| {
        o.host_port_whitelist = Some(vec![wisp_config::HostPortRule {
            host: "10.0.0.0/8".to_owned(),
            port: 27017,
        }]);
    });
    assert!(matches!(
        p.check_host("10.1.2.3", 27017),
        Err(ProxyError::PrivateBlocked(_))
    ));
}

#[test]
fn mapped_ipv6_rules_cover_the_ipv4_range() {
    let rule = IpPattern::parse("::ffff:5.188.124.0/120").unwrap();
    assert!(rule.contains("5.188.124.21".parse().unwrap()));
    assert!(rule.contains("::ffff:5.188.124.21".parse().unwrap()));
    assert!(!rule.contains("5.188.125.1".parse().unwrap()));
    assert!(IpPattern::parse("::ffff:5.188.124.21").is_some());
    assert!(IpPattern::parse("::ffff:0.0.0.0/64").is_none());
    let p = policy(|o| {
        o.allow_direct_ip = true;
        o.ip_blacklist = Some(vec!["::ffff:5.188.124.21/128".to_owned()]);
    });
    assert!(matches!(
        p.check("5.188.124.21", 443),
        Err(ProxyError::HostBlocked(_))
    ));
}

#[tokio::test]
async fn policy_resolve_checks_literals_and_shares_resolvers() {
    let p = policy(|o| o.allow_direct_ip = true);
    assert!(matches!(
        p.resolve("127.0.0.1", 443).await,
        Err(ProxyError::LoopbackBlocked(_))
    ));
    assert!(matches!(
        p.resolve("16843009", 443).await,
        Err(ProxyError::InvalidHost)
    ));
    let open = policy(|o| {
        o.allow_direct_ip = true;
        o.allow_loopback_ips = true;
        o.allow_private_ips = true;
    });
    assert_eq!(
        open.resolve("[::1]", 443).await.unwrap(),
        vec!["[::1]:443".parse().unwrap()]
    );
    let first = shared_dns(&DnsSettings::default()).unwrap();
    let second = shared_dns(&DnsSettings::default()).unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    let other = DnsSettings {
        servers: vec!["192.0.2.53".parse().unwrap()],
        ..DnsSettings::default()
    };
    assert!(!Arc::ptr_eq(&first, &shared_dns(&other).unwrap()));
}
