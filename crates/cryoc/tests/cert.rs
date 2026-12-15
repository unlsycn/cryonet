use std::process::Command;

use serde_json::{Value, json};

#[test]
fn sign_and_inspect_mixed_hosts_and_networks() {
    let dir = tempfile::tempdir().unwrap();
    let cert = |args: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_cryoc"))
            .current_dir(dir.path())
            .arg("cert")
            .args(args.split_whitespace())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    cert("ca --name ca --out-crt ca.crt --out-key ca.key");
    cert(
        "sign --ca-crt ca.crt --ca-key ca.key --name host --out-crt host.crt --out-key host.key \
        --ip fd00::1 --ip 10.0.0.32/27 --ip 10.0.0.1 --ip fd00:1::/64",
    );
    let details: Value = serde_json::from_slice(&cert("inspect host.crt --json")).unwrap();
    assert_eq!(
        details["routes"],
        json!(["10.0.0.1/32", "10.0.0.32/27", "fd00::1/128", "fd00:1::/64"])
    );
    cert("verify --ca ca.crt --cert host.crt");
}
