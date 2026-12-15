use crate::{
    Blocklist, CAPool, CaPrivateKey, Certificate, Error, NodeClaims, NodePrivateKey, NodePublicKey,
    derive_interface_name, derive_node_id, format_fingerprint, format_node_id, pem,
};

fn ca(seed: u8, not_after: u64) -> (CaPrivateKey, Certificate) {
    let key = CaPrivateKey::from_pem(&pem::encode("CRYONET CA PRIVATE KEY", &[seed; 32])).unwrap();
    let cert = Certificate::new_ca(
        format!("Cryonet CA {seed}"),
        100,
        not_after,
        vec![
            "fd00::/64".parse().unwrap(),
            "10.122.133.0/24".parse().unwrap(),
        ],
        crate::CAP_RELAY,
        &key,
    )
    .unwrap();
    (key, cert)
}

fn host_key() -> NodePrivateKey {
    NodePrivateKey::from_pem(&pem::encode("CRYONET PRIVATE KEY", &[53; 32])).unwrap()
}

fn claims() -> NodeClaims {
    NodeClaims {
        name: "r1".into(),
        not_before: 200,
        not_after: 300,
        public_key: host_key().public_key().to_bytes(),
        routes: vec![
            "fd00::1/128".parse().unwrap(),
            "10.122.133.33/32".parse().unwrap(),
        ],
        capabilities: crate::CAP_RELAY,
    }
}

#[test]
fn canonical_node_encoding_and_strict_signature() {
    let (key, ca) = ca(42, 500);
    let node = Certificate::sign_node(claims(), &ca, &key).unwrap();
    let mut reordered = claims();
    reordered.routes.reverse();
    let equivalent = Certificate::sign_node(reordered, &ca, &key).unwrap();
    let bytes = node.as_bytes();
    assert_eq!(&bytes[..6], b"CRYO\x01\x02");
    assert_eq!(&bytes[6..14], &200u64.to_be_bytes());
    assert_eq!(node.capabilities(), crate::CAP_RELAY);
    assert_eq!(
        &bytes[bytes.len() - 72..bytes.len() - 64],
        &1u64.to_be_bytes()
    );
    let mut reserved = bytes.to_vec();
    reserved[bytes.len() - 65] |= 2;
    assert!(Certificate::decode(&reserved).is_err());
    assert_eq!(bytes, equivalent.as_bytes());
    assert_eq!(
        Certificate::from_pem(&node.to_pem()).unwrap().as_bytes(),
        bytes
    );

    let mut trailing = bytes.to_vec();
    trailing.push(0);
    assert!(Certificate::decode(&trailing).is_err());

    let route_offset = 23 + node.name().len() + 32 + 32 + 1;
    let mut unsorted = bytes.to_vec();
    unsorted[route_offset..route_offset + 24].rotate_left(6);
    assert!(Certificate::decode(&unsorted).is_err());

    let mut modified_signature = bytes.to_vec();
    *modified_signature.last_mut().unwrap() ^= 1;
    let pool = CAPool::from_pem(&ca.to_pem()).unwrap();
    assert!(matches!(
        pool.verify_node_cert(&modified_signature, &Blocklist::default(), 200),
        Err(Error::Signature)
    ));
}

#[test]
fn ca_pool_enforces_time_capabilities_and_revocation() {
    let (key, issuer) = ca(42, 500);
    let (_, alternate) = ca(43, 600);
    let node = Certificate::sign_node(claims(), &issuer, &key).unwrap();
    let pool = CAPool::from_pem(&format!("{}\n{}", alternate.to_pem(), issuer.to_pem())).unwrap();
    assert_eq!(pool.earliest_not_after(), 500);
    let clear = Blocklist::default();
    for now in [200, 300] {
        pool.verify_node(&node, &clear, now).unwrap();
    }
    assert!(matches!(
        pool.verify_node(&node, &clear, 301),
        Err(Error::Time(301))
    ));
    assert!(matches!(
        CAPool::from_pem(&alternate.to_pem())
            .unwrap()
            .verify_node(&node, &clear, 200),
        Err(Error::UnknownIssuer(_))
    ));
    for fingerprint in [issuer.fingerprint(), node.fingerprint()] {
        let blocklist = Blocklist::parse(&format!(
            "# Revoked certificates\n{} # withdrawn\n",
            format_fingerprint(&fingerprint)
        ))
        .unwrap();
        assert!(matches!(
            pool.verify_node(&node, &blocklist, 200),
            Err(Error::Blocklisted)
        ));
    }

    let mut overlong = claims();
    overlong.not_after = 501;
    assert!(matches!(
        Certificate::sign_node(overlong, &issuer, &key),
        Err(Error::IssuerTime)
    ));
    let mut subnet_violation = claims();
    subnet_violation
        .routes
        .push("10.122.134.1/32".parse().unwrap());
    assert!(matches!(
        Certificate::sign_node(subnet_violation, &issuer, &key),
        Err(Error::Subnet(_))
    ));
    let restricted = Certificate::new_ca(
        "restricted".into(),
        100,
        500,
        vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
        0,
        &key,
    )
    .unwrap();
    assert!(matches!(
        Certificate::sign_node(claims(), &restricted, &key),
        Err(Error::Capabilities)
    ));
    let ordinary = NodeClaims {
        capabilities: 0,
        ..claims()
    };
    Certificate::sign_node(ordinary.clone(), &restricted, &key).unwrap();
    let empty = Certificate::new_ca("empty".into(), 100, 500, vec![], 0, &key).unwrap();
    assert!(matches!(
        Certificate::sign_node(ordinary, &empty, &key),
        Err(Error::Subnet(_))
    ));
}

#[test]
fn pem_key_types_and_local_credentials() {
    let (key, ca) = ca(42, 500);
    assert!(matches!(
        NodePrivateKey::from_pem(&key.to_pem()),
        Err(Error::PemLabel { .. })
    ));
    let node = Certificate::sign_node(claims(), &ca, &key).unwrap();
    let host = NodePrivateKey::from_pem(&host_key().to_pem()).unwrap();
    node.validate_local_key(&host, 200).unwrap();
    let other = NodePrivateKey::from_pem(&pem::encode("CRYONET PRIVATE KEY", &[54; 32])).unwrap();
    assert!(matches!(
        node.validate_local_key(&other, 200),
        Err(Error::KeyMismatch)
    ));
    assert!(matches!(
        node.validate_local_key(&host, 199),
        Err(Error::Time(199))
    ));
}

#[test]
fn rejects_non_contributory_x25519_public_key_encodings() {
    let low_order = [
        [0; 32],
        [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
    ];
    let (ca_key, ca_cert) = ca(42, 500);
    for mut public_key in low_order {
        assert!(NodePublicKey::from_pem(&pem::encode("CRYONET PUBLIC KEY", &public_key)).is_err());
        let mut claims = claims();
        claims.public_key = public_key;
        assert!(Certificate::sign_node(claims, &ca_cert, &ca_key).is_err());

        public_key[31] |= 0x80;
        assert!(NodePublicKey::from_pem(&pem::encode("CRYONET PUBLIC KEY", &public_key)).is_err());
    }
    assert!(NodePublicKey::from_pem(&host_key().public_key().to_pem()).is_ok());
}

#[test]
fn identity_and_interface_names_use_the_same_node_id() {
    assert_eq!(format_node_id(derive_node_id("r1")), "9d8c7d4a28eb4d9c");
    assert_eq!(derive_interface_name("cn", "r1").unwrap(), "cn-r1");
    assert_eq!(derive_interface_name("cn", "a.b").unwrap(), "cn_ab_yx4pdss");
    assert_eq!(
        derive_interface_name("c", "abcdefghijklm").unwrap(),
        "c_abcd_6amqfdq"
    );
    assert!(derive_interface_name("CN", "r1").is_err());
}

#[test]
fn interface_names_preserve_the_prefix_within_linux_limits() {
    for (prefix, name, expected) in [
        ("senesperejo", "r1", "senesperejo-r1"),
        ("mesh", "long-device-name", "mesh_lo_cmqx518"),
        ("senesperejo", "long-device-name", "senesperejo_cmq"),
    ] {
        assert_eq!(derive_interface_name(prefix, name).unwrap(), expected);
    }
    assert!(derive_interface_name("senesperejo1", "r1").is_err());
}

#[test]
fn authorized_prefixes_cover_their_full_range_and_stay_within_ca_grants() {
    let (key, ca) = ca(42, 500);
    let issue = |routes: &[&str]| {
        Certificate::sign_node(
            NodeClaims {
                routes: routes.iter().map(|s| s.parse().unwrap()).collect(),
                ..claims()
            },
            &ca,
            &key,
        )
    };
    let cert = issue(&["fd00::100/120", "10.122.133.64/26", "10.122.133.128/32"]).unwrap();
    let cert = CAPool::from_pem(&ca.to_pem())
        .unwrap()
        .verify_node_cert(cert.as_bytes(), &Blocklist::default(), 250)
        .unwrap();
    for ip in [
        "10.122.133.64",
        "10.122.133.127",
        "10.122.133.128",
        "fd00::100",
        "fd00::1ff",
    ] {
        assert!(cert.allows(ip.parse().unwrap()), "{ip}");
    }
    for ip in ["10.122.133.63", "10.122.133.129", "fd00::ff", "fd00::200"] {
        assert!(!cert.allows(ip.parse().unwrap()), "{ip}");
    }
    // The first address is in the CA's /64, but the second half is outside.
    assert!(matches!(issue(&["fd00::/63"]), Err(Error::Subnet(_))));
    for invalid in [
        &[][..],
        &["10.122.133.1/24"],
        &["fd00::1/128", "fd00::1/128"],
        &["10.122.133.0/25", "10.122.133.70/32"],
        &["fd00::100/120", "fd00::180/121"],
    ] {
        assert!(
            matches!(issue(invalid), Err(Error::Encoding(_))),
            "{invalid:?}"
        );
    }
}

#[test]
fn both_families_share_the_255_route_limit() {
    let (key, ca) = ca(42, 500);
    let mut claims = claims();
    claims
        .routes
        .extend((2..=254).map(|n| format!("fd00::{n:x}/128").parse::<crate::IpNet>().unwrap()));
    let full = Certificate::sign_node(claims.clone(), &ca, &key).unwrap();
    assert_eq!(
        Certificate::decode(full.as_bytes()).unwrap().routes().len(),
        255
    );
    claims.routes.push("fd00::ff/128".parse().unwrap());
    assert!(matches!(
        Certificate::sign_node(claims, &ca, &key),
        Err(Error::Encoding(_))
    ));
}

#[test]
fn overlay_networks_exclude_reserved_ranges_even_inside_a_larger_prefix() {
    for route in [
        "0.0.0.0/32",
        "127.1.2.3/32",
        "169.254.0.0/16",
        "169.0.0.0/8",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "::/128",
        "::1/128",
        "::ffff:10.0.0.1/128",
        "fe80::/10",
        "ff02::/16",
        "fd00::1/64",
    ] {
        assert!(!crate::valid_route(&route.parse().unwrap()), "{route}");
    }
}
