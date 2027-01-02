use super::*;

#[test]
fn parse_proxy_state_handles_enabled_and_disabled() {
    let on = State::parse(
        "Enabled: Yes\nServer: 127.0.0.1\nPort: 7890\nAuthenticated Proxy Enabled: 0\n",
    )
    .unwrap();
    assert_eq!(
        on,
        State {
            enabled: true,
            server: "127.0.0.1".into(),
            port: 7890
        }
    );
    let off = State::parse("Enabled: No\nServer: \nPort: 0\n").unwrap();
    assert!(!off.enabled && off.server.is_empty() && off.port == 0);
}

#[derive(Default)]
struct Fake {
    wifi: [State; 3],
    ethernet: [State; 3],
    fail: Vec<&'static str>,
    writes: usize,
}

impl Fake {
    fn run(&mut self, args: &[&str]) -> Result<String, String> {
        let command = args[0];
        if command == "-listallnetworkservices" {
            return Ok("header\nWi-Fi\nUSB LAN\n*Disabled\n".into());
        }
        if self.fail.first() == Some(&command) {
            return Err(format!("{} failed", self.fail.remove(0)));
        }
        let states = match args[1] {
            "Wi-Fi" => &mut self.wifi,
            "USB LAN" => &mut self.ethernet,
            other => panic!("unexpected service {other}"),
        };
        let index = match command {
            "-getwebproxy" | "-setwebproxy" | "-setwebproxystate" => 0,
            "-getsecurewebproxy" | "-setsecurewebproxy" | "-setsecurewebproxystate" => 1,
            "-getsocksfirewallproxy" | "-setsocksfirewallproxy" | "-setsocksfirewallproxystate" => {
                2
            }
            _ => panic!("unexpected command {command}"),
        };
        let state = &mut states[index];
        if command.starts_with("-get") {
            let enabled = if state.enabled { "Yes" } else { "No" };
            return Ok(format!(
                "Enabled: {enabled}\nServer: {}\nPort: {}\n",
                state.server, state.port
            ));
        }
        self.writes += 1;
        if command.ends_with("state") {
            assert!(matches!(args[2], "on" | "off"));
            state.enabled = args[2] == "on";
        } else {
            state.server = args[2].to_owned();
            state.port = args[3].parse().unwrap();
            state.enabled = true;
        }
        Ok(String::new())
    }
}

#[test]
fn quit_disables_inherited_lumi_listener_and_restores_other_proxies() {
    let mut fake = Fake::default();
    fake.wifi.fill(State::local(7897));
    fake.ethernet = [
        State {
            enabled: true,
            server: "proxy.example".into(),
            port: 7897,
        },
        State::local(8888),
        State {
            enabled: false,
            ..State::local(9099)
        },
    ];
    let ethernet = fake.ethernet.clone();
    let mut guard = None;
    for port in [7897, 7901] {
        apply(&mut guard, port, &mut |args| fake.run(args)).unwrap();
        assert!(
            fake.wifi
                .iter()
                .chain(&fake.ethernet)
                .all(|s| *s == State::local(port))
        );
    }
    restore(&mut guard, &mut |args| fake.run(args)).unwrap();
    assert!(fake.wifi.iter().all(|state| !state.enabled));
    assert_eq!(fake.ethernet, ethernet);
    assert!(guard.is_none());
    restore(&mut guard, &mut |_| {
        panic!("second restore must be a no-op")
    })
    .unwrap();
}

#[test]
fn quit_respects_changes_to_individual_protocols() {
    let mut fake = Fake::default();
    fake.wifi.fill(State::local(8080));
    let mut guard = None;
    apply(&mut guard, 7897, &mut |args| fake.run(args)).unwrap();
    fake.wifi[0] = State::local(9000);
    fake.wifi[1].enabled = false;
    restore(&mut guard, &mut |args| fake.run(args)).unwrap();
    assert_eq!(fake.wifi[0], State::local(9000));
    assert!(!fake.wifi[1].enabled);
    assert_eq!(fake.wifi[2], State::local(8080));
    assert!(fake.ethernet.iter().all(|s| !s.enabled));
}

#[test]
fn restore_retries_partial_disables_and_continues_other_services() {
    let mut fake = Fake::default();
    fake.wifi[0] = State {
        enabled: false,
        ..State::local(8080)
    };
    let mut guard = None;
    apply(&mut guard, 7897, &mut |args| fake.run(args)).unwrap();
    fake.fail = vec!["-setwebproxystate", "-getsecurewebproxy"];
    assert!(restore(&mut guard, &mut |args| fake.run(args)).is_err());
    assert_eq!(fake.wifi[0], State::local(8080));
    assert_eq!(fake.wifi[1], State::local(7897));
    assert!(!fake.wifi[2].enabled);
    assert!(fake.ethernet.iter().all(|s| !s.enabled));
    restore(&mut guard, &mut |args| fake.run(args)).unwrap();
    assert!(fake.wifi.iter().all(|s| !s.enabled));
    assert_eq!(fake.wifi[0].port, 8080);
    assert!(guard.is_none());
}

#[test]
fn failed_capture_does_not_write_and_failed_rollback_remains_retryable() {
    let mut fake = Fake::default();
    let mut guard = None;
    fake.fail = vec!["-getsocksfirewallproxy"];
    assert!(apply(&mut guard, 7897, &mut |args| fake.run(args)).is_err());
    assert_eq!(fake.writes, 0);
    assert!(guard.is_none());
    fake.fail = vec!["-setsecurewebproxy", "-setwebproxystate"];
    let error = apply(&mut guard, 7897, &mut |args| fake.run(args)).unwrap_err();
    assert!(error.contains("-setsecurewebproxy") && error.contains("-setwebproxystate"));
    assert_eq!(fake.wifi[0], State::local(7897));
    restore(&mut guard, &mut |args| fake.run(args)).unwrap();
    assert!(fake.wifi.iter().all(|s| !s.enabled));
    assert!(guard.is_none());
}
