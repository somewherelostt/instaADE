//! Orchestrator, a desktop app that runs a team of coding agents, on macOS. Its daemon runs on
//! every machine it works on, and the app connects to a remote daemon over HTTP: the remote
//! host's listener takes a one-time pairing code and gives the app its own credential. So
//! InstaADE installs Orchestrator's self-hosted host on the sandbox with Orchestrator's own
//! installer, with its listener on the sandbox's network (`PORT`, which the app publishes),
//! and pairs them: `ao remote pair` prints a code, and the app opens
//! `ao-app://remote-hosts/add`, which fills in Orchestrator's Add host form with the published
//! address and the code. The user checks it there and clicks Add host.
//! On this computer: find the real Orchestrator app by its bundle identifier and signature, and
//! read its version from its `Info.plist`.

use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::ade::{OpenProbe, Pairing, Platform, Probe};
use crate::process::{command, run_bounded};

pub const ID: &str = "orchestrator";
pub const NAME: &str = "Orchestrator";
pub const SHORT_NAME: &str = "Orchestrator";
/// Orchestrator's app also ships for Windows and Linux. Its Windows build is not signed yet, so
/// InstaADE lists it on macOS only, where it can check the app before it hands it a code.
pub const PLATFORMS: &[Platform] = &[Platform::MacOs];
pub const DOWNLOAD_URL: &str = "https://orchestrator.inc";
/// The scheme of the link that fills in Orchestrator's Add host form.
pub const URL_SCHEME: &str = "ao-app";

/// The port Orchestrator's remote listener takes on the sandbox (its `--lan` listener), which
/// the app publishes for pairing.
pub const PORT: u16 = 3011;

// ---- this computer ----

const BUNDLE: &str = "Agent Orchestrator.app";
const VERSION_KEY: &str = "CFBundleShortVersionString";
const ID_KEY: &str = "CFBundleIdentifier";

/// The bundle identifier of the Orchestrator app.
pub const BUNDLE_ID: &str = "dev.agent-orchestrator.desktop";
/// The code requirement the Orchestrator app must satisfy: its identifier, signed with
/// Orchestrator's Developer ID (team X9LNSP8MC2). The link holds a pairing code, so only an
/// app that meets it may get one.
pub const REQUIREMENT: &str = r#"identifier "dev.agent-orchestrator.desktop" and anchor apple generic and certificate leaf[subject.OU] = "X9LNSP8MC2""#;
/// A signature check that takes longer counts as failed.
const VERIFY_TIMEOUT: Duration = Duration::from_secs(30);

/// The Orchestrator app in `/Applications` or `~/Applications`, if one there is the real one
/// (`verify`). A bundle that only has the name counts as not installed.
pub fn locate() -> Option<PathBuf> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let mut dirs = vec![PathBuf::from("/Applications")];
    dirs.extend(dirs::home_dir().map(|h| h.join("Applications")));
    locate_in(&dirs, verify)
}

/// The newest Orchestrator bundle in `dirs` that `verify` accepts (`ade::newest_app`).
pub fn locate_in(dirs: &[PathBuf], verify: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    let apps = dirs
        .iter()
        .map(|d| d.join(BUNDLE))
        .filter(|app| app.join("Contents").join("Info.plist").is_file());
    crate::ade::newest_app(apps, |app| plist_string(app, VERSION_KEY).ok(), verify)
}

/// True when the bundle at `app` is the real Orchestrator, read from disk each time: its
/// `Info.plist` names `BUNDLE_ID`, and codesign finds its signature valid and meeting
/// `REQUIREMENT`. Blocks for a few seconds.
pub fn verify(app: &Path) -> bool {
    verify_with(app, codesign_meets_requirement)
}

/// `verify` with the signature check `signed`.
pub fn verify_with(app: &Path, signed: impl Fn(&Path) -> bool) -> bool {
    plist_string(app, ID_KEY).is_ok_and(|id| id == BUNDLE_ID) && signed(app)
}

/// `codesign --verify --strict` of `app` against `REQUIREMENT`, run with no shell and a
/// deadline. Anything but exit 0 fails, and so does every platform but macOS.
pub fn codesign_meets_requirement(app: &Path) -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    let mut cmd = command("/usr/bin/codesign");
    cmd.arg("--verify")
        .arg("--strict")
        .arg(format!("-R={REQUIREMENT}"))
        .arg(app);
    matches!(run_bounded(cmd, VERIFY_TIMEOUT), Ok((Some(0), _, _)))
}

/// A string from the bundle's `Info.plist` (XML or binary).
fn plist_string(app: &Path, key: &str) -> Result<String> {
    let plist = app.join("Contents").join("Info.plist");
    let value = plist::Value::from_file(&plist)
        .with_context(|| format!("could not read {}", plist.display()))?;
    Ok(value
        .as_dictionary()
        .and_then(|d| d.get(key))
        .and_then(plist::Value::as_string)
        .with_context(|| format!("no {key} in {}", plist.display()))?
        .trim()
        .to_string())
}

/// The version in the bundle's `Info.plist`, such as `0.15.10`.
pub fn version(app: &Path) -> Result<String> {
    let v = plist_string(app, VERSION_KEY)?;
    if !crate::ade::t3::valid_version(&v) {
        bail!("unrecognized Orchestrator version: {v}");
    }
    Ok(v)
}

/// Test only: a bundle named `Agent Orchestrator.app` in `dir` whose `Info.plist` has `id` and
/// `version`. It has no code and no signature.
#[cfg(test)]
pub(crate) fn test_bundle(dir: &Path, id: &str, version: &str) -> PathBuf {
    let mut d = plist::Dictionary::new();
    d.insert(ID_KEY.into(), id.into());
    d.insert(VERSION_KEY.into(), version.into());
    let app = dir.join(BUNDLE);
    std::fs::create_dir_all(app.join("Contents")).unwrap();
    plist::Value::Dictionary(d)
        .to_file_xml(app.join("Contents").join("Info.plist"))
        .unwrap();
    app
}

// ---- the sandbox ----

/// The activity probe the setup writes. Open on a sandbox that is not connected reruns the
/// setup, so a change to the probe reaches the sandbox at its next pairing.
pub const PROBE: Probe = Probe {
    name: "orchestrator",
    script: include_str!("../../assets/orchestrator-probe"),
};

/// The probe's install script, which the setup runs (`OpenProbe::script`).
const OPEN_PROBE: OpenProbe = OpenProbe {
    probe: PROBE,
    prep: "",
};

pub const PAIRING: Pairing = Pairing {
    script: PAIR_SCRIPT,
    port: PORT,
    code: parse_pair_code,
    link: pairing_link,
};

/// Installs Orchestrator's self-hosted host when the sandbox has none, then makes sure it runs
/// and listens on `PORT`. Orchestrator's installer (`bootstrap-self-hosted.sh --lan`) puts the
/// newest stable release under `~/.ao/host`, links `~/.local/bin/ao`, runs the daemon as the
/// `ao-self-hosted` systemd user service with lingering on, so it runs from boot, and turns its
/// remote listener on, on every address of the sandbox, with no tunnel. It needs `sudo` for its
/// packages and for lingering. Without a terminal it skips its sign-in step. A host the
/// sandbox already has keeps its version and its sessions: InstaADE never updates or restarts
/// it. Before the installer, it turns lingering on and waits up to 30 s for the user manager's
/// bus, which the installer needs and which starts a moment after lingering does. The download
/// stops after 60 s and the installer after 15 minutes. A failure prints the
/// last lines of what failed and one short line.
const INSTALL_SCRIPT: &str = r#"set -eu
export PATH="$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
ao="$HOME/.local/bin/ao"
# The daemon is a systemd user service. Over exec there is no login, so the user manager runs
# only with lingering on, and it starts a moment after lingering is turned on: wait for its bus.
sudo -n loginctl enable-linger "$(id -un)" >/dev/null 2>&1 || true
i=0
while [ ! -S "$XDG_RUNTIME_DIR/bus" ] && [ "$i" -lt 30 ]; do
  sleep 1
  i=$((i + 1))
done
if [ ! -x "$ao" ]; then
  if ! curl -fsSL --max-time 60 https://raw.githubusercontent.com/OrchestratorInc/agent-orchestrator/main/scripts/bootstrap-self-hosted.sh -o "$tmp/install.sh"; then
    echo "Could not download Orchestrator's installer." >&2
    exit 1
  fi
  rc=0
  timeout -k 10 900 bash "$tmp/install.sh" --lan </dev/null >"$tmp/log" 2>&1 || rc=$?
  if [ "$rc" -ne 0 ]; then
    # The pairing details the installer prints come last and only on success.
    grep -v -i -e 'pairing code' -e 'password' "$tmp/log" | tail -n 3 >&2
    if [ "$rc" -eq 124 ]; then
      echo "Orchestrator's installer did not finish in 15 minutes." >&2
    else
      echo "Orchestrator's installer failed." >&2
    fi
    exit 1
  fi
fi
systemctl --user start ao-self-hosted.service >/dev/null 2>&1 || true
# Releases before `ao remote` name it `ao remote-host enable`.
timeout -k 2 30 "$ao" remote on --lan-only </dev/null >/dev/null 2>&1 \
  || timeout -k 2 30 "$ao" remote-host enable </dev/null >/dev/null 2>&1 || true
end=$(( $(date +%s) + 60 ))
while [ "$(date +%s)" -lt "$end" ]; do
  if curl -s -o /dev/null --max-time 2 http://127.0.0.1:__PORT__/; then
    timeout -k 2 5 "$ao" version 2>/dev/null | head -n 1 || true
    __PROBE__
    exit 0
  fi
  sleep 1
done
echo "Orchestrator's remote listener did not start on port __PORT__." >&2
exit 1
"#;

/// The setup: the host (`INSTALL_SCRIPT`), then the probe. A probe that cannot be written,
/// such as on a sandbox without `sudo`, leaves the setup done, without the probe.
pub fn setup_script() -> String {
    let probe = format!(
        "( {} ) >/dev/null 2>&1 || echo \"Could not install Orchestrator's idle probe.\" >&2",
        probe_subshell()
    );
    INSTALL_SCRIPT
        .replace("__PORT__", &PORT.to_string())
        .replace("__PROBE__", &probe)
}

/// `OPEN_PROBE`'s script, in a form that runs in a subshell: its own `exit 0` ends only the
/// subshell.
fn probe_subshell() -> String {
    format!("sh -c {}", shell_quote(&OPEN_PROBE.script()))
}

/// `s` in single quotes, for a POSIX shell.
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Prints a one-time pairing code: one device can use it, within 10 minutes. Releases before
/// `ao remote` name it `ao remote-host pair`.
pub const PAIR_SCRIPT: &str = r#"ao="$HOME/.local/bin/ao"; "$ao" remote pair </dev/null 2>/dev/null || "$ao" remote-host pair </dev/null"#;

/// The code from the `Pairing code: <code>` line of `ao remote pair`. Never the `Password:`
/// line of a release from before pairing codes: that password does not expire, and the link
/// would carry it.
pub fn parse_pair_code(stdout: &str) -> Option<String> {
    stdout.lines().find_map(|l| {
        let code = l.trim().strip_prefix("Pairing code:")?.trim();
        (!code.is_empty() && code.chars().all(|c| c.is_ascii_graphic())).then(|| code.to_string())
    })
}

/// The `ao-app://remote-hosts/add` link for a published port URL and a pairing code. It fills
/// in Orchestrator's Add host form, and adds nothing until the user clicks Add host.
pub fn pairing_link(port_url: &str, code: &str) -> String {
    format!(
        "ao-app://remote-hosts/add?address={}&code={}",
        encode(port_url.trim_end_matches('/')),
        encode(code)
    )
}

/// Percent-encodes everything but the unreserved characters.
fn encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed(ok: bool) -> impl Fn(&Path) -> bool {
        move |_| ok
    }

    #[test]
    fn the_link_fills_in_add_host_with_the_address_and_the_code() {
        assert_eq!(
            pairing_link("https://3011-abc.instabox.dev/", "ABCD-1234"),
            "ao-app://remote-hosts/add?address=https%3A%2F%2F3011-abc.instabox.dev&code=ABCD-1234"
        );
        assert_eq!(
            (PAIRING.link)("https://h", "a&b=c"),
            "ao-app://remote-hosts/add?address=https%3A%2F%2Fh&code=a%26b%3Dc"
        );
        assert_eq!(PAIRING.port, PORT);
        assert!(pairing_link("https://h", "x").starts_with(&format!("{URL_SCHEME}://")));
    }

    #[test]
    fn the_code_comes_from_the_pairing_code_line_only() {
        let out = "Pair this host\nAddress: http://10.0.0.5:3011\nPairing code: K7QX-92MD\nOne device can use it, within 10 minutes.\n";
        assert_eq!(parse_pair_code(out).as_deref(), Some("K7QX-92MD"));
        assert_eq!((PAIRING.code)(out).as_deref(), Some("K7QX-92MD"));
        // An older release prints its long-lived password instead: never put it in a link.
        assert_eq!(
            parse_pair_code("Address: http://h:3011\nPassword: hunter2\n"),
            None
        );
        assert_eq!(parse_pair_code("Pairing code:   \n"), None);
        assert_eq!(parse_pair_code("Pairing code: a b\n"), None);
        assert_eq!(parse_pair_code(""), None);
    }

    #[test]
    fn the_setup_installs_only_when_ao_is_missing_and_waits_for_the_listener() {
        let s = setup_script();
        assert!(s.starts_with("set -eu\n"));
        assert!(s.contains(r#"if [ ! -x "$ao" ]; then"#));
        assert!(s.contains("bootstrap-self-hosted.sh -o \"$tmp/install.sh\""));
        assert!(s.contains("bash \"$tmp/install.sh\" --lan </dev/null"));
        assert!(s.contains("http://127.0.0.1:3011/"));
        assert!(!s.contains("__PORT__"));
        // The probe goes in after the listener answers, in a subshell whose exit ends only it.
        assert!(
            s.contains("( sh -c 'set -eu\nprobe=/usr/local/lib/instabox/activity.d/orchestrator")
        );
        assert!(s.contains("Could not install Orchestrator's idle probe."));
        // The user manager is up before the installer asks for it.
        let linger = s.find("enable-linger").unwrap();
        assert!(linger < s.find("$XDG_RUNTIME_DIR/bus").unwrap());
        assert!(s.find("$XDG_RUNTIME_DIR/bus").unwrap() < s.find("install.sh").unwrap());
        assert_eq!(s.matches("activity.d/orchestrator").count(), 1);
    }

    #[test]
    fn the_setup_never_prints_the_pairing_details_of_a_failed_install() {
        assert!(INSTALL_SCRIPT.contains("grep -v -i -e 'pairing code' -e 'password'"));
    }

    #[test]
    fn shell_quote_survives_single_quotes() {
        assert_eq!(shell_quote("a'b"), r"'a'\''b'");
    }

    #[test]
    fn a_setup_and_its_probe_run_in_sh() {
        // Parse only (-n): the setup and the probe's installer are valid shell.
        for script in [setup_script(), OPEN_PROBE.script()] {
            let status = std::process::Command::new("sh")
                .arg("-n")
                .arg("-c")
                .arg(&script)
                .status()
                .unwrap();
            assert!(status.success(), "{script}");
        }
    }

    #[test]
    fn only_the_real_app_is_found() {
        let dir = tempfile::tempdir().unwrap();
        let real = test_bundle(dir.path(), BUNDLE_ID, "0.15.10");
        let dirs = [dir.path().to_path_buf()];
        assert_eq!(locate_in(&dirs, signed(true)), Some(real.clone()));
        assert_eq!(locate_in(&dirs, signed(false)), None);
        assert!(verify_with(&real, signed(true)));
        assert!(!verify_with(&real, signed(false)));
        assert_eq!(version(&real).unwrap(), "0.15.10");
        let other = tempfile::tempdir().unwrap();
        let fake = test_bundle(other.path(), "com.example.fake", "9.9.9");
        assert!(!verify_with(&fake, signed(true)));
    }

    #[test]
    fn the_requirement_names_the_identifier_and_the_team() {
        assert!(REQUIREMENT.contains(BUNDLE_ID));
        assert!(REQUIREMENT.contains("X9LNSP8MC2"));
    }
}
