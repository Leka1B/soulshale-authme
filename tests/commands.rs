//! Pure command-help and alias resolution tests (no server required).

use soulshale_authmereloaded::commands::help;

#[test]
fn help_top_level_aliases_resolve() {
    for alias in ["login", "l", "log"] {
        assert_eq!(
            help::resolve_top_level(alias).map(|info| info.path),
            Some("login")
        );
    }
    for alias in ["register", "reg"] {
        assert_eq!(
            help::resolve_top_level(alias).map(|info| info.path),
            Some("register")
        );
    }
    for alias in ["unregister", "unreg"] {
        assert_eq!(
            help::resolve_top_level(alias).map(|info| info.path),
            Some("unregister")
        );
    }
    for alias in ["changepassword", "changepass", "cp"] {
        assert_eq!(
            help::resolve_top_level(alias).map(|info| info.path),
            Some("changepassword")
        );
    }
    for alias in ["help", "hlp", "h", "sos", "?"] {
        assert_eq!(
            help::resolve_top_level(alias).map(|info| info.path),
            Some("help")
        );
    }
}

#[test]
fn authme_subcommand_aliases_resolve() {
    let cases = [
        ("register", "authme.register"),
        ("reg", "authme.register"),
        ("unregister", "authme.unregister"),
        ("forcelogin", "authme.forcelogin"),
        ("login", "authme.forcelogin"),
        ("password", "authme.password"),
        ("changepassword", "authme.password"),
        ("cp", "authme.password"),
        ("lastlogin", "authme.lastlogin"),
        ("accounts", "authme.accounts"),
        ("getip", "authme.getip"),
        ("spawn", "authme.spawn"),
        ("setspawn", "authme.setspawn"),
        ("firstspawn", "authme.firstspawn"),
        ("setfirstspawn", "authme.setfirstspawn"),
        ("purge", "authme.purge"),
        ("purgeplayer", "authme.purgeplayer"),
        ("resetpos", "authme.resetpos"),
        ("purgelastposition", "authme.resetpos"),
        ("reload", "authme.reload"),
        ("version", "authme.version"),
        ("about", "authme.version"),
        ("help", "authme.help"),
    ];
    for (alias, path) in cases {
        assert_eq!(
            help::closest_child("authme", alias)
                .filter(|(_, score)| *score == 0.0)
                .map(|(info, _)| info.path),
            Some(path),
            "alias {alias}"
        );
    }
}

#[test]
fn typo_suggestions_match_authme_threshold() {
    let (info, score) = help::closest_child("authme", "forcelogin").expect("exact");
    assert_eq!(info.path, "authme.forcelogin");
    assert_eq!(score, 0.0);

    let (info, score) = help::closest_child("authme", "forcelog").expect("close");
    assert_eq!(info.path, "authme.forcelogin");
    assert!(score > 0.0 && score <= 0.75);

    assert!(help::closest_child("authme", "zzzzzzzzzzzzzzzzzzzz").is_none());
}

#[test]
fn help_metadata_has_expected_paths() {
    for path in [
        "authme",
        "login",
        "logout",
        "register",
        "unregister",
        "changepassword",
        "authme.register",
        "authme.unregister",
        "authme.forcelogin",
        "authme.password",
        "authme.lastlogin",
        "authme.accounts",
        "authme.getip",
        "authme.spawn",
        "authme.setspawn",
        "authme.firstspawn",
        "authme.setfirstspawn",
        "authme.purge",
        "authme.purgeplayer",
        "authme.resetpos",
        "authme.reload",
        "authme.version",
        "authme.help",
    ] {
        assert!(help::find_path(path).is_some(), "missing {path}");
    }
}
