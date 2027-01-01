use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use kana_tee_core::api::KanaTeeApi;
use kana_tee_core::crypto::{CryptoProvider, KernelCrypto};
use kana_tee_core::gatekeeper::{
    Clock, GateKeeperService, GatekeeperPolicy, SoftwareGatekeeper, SystemClock,
};
use kana_tee_core::hat::{AuthTokenSigner, HatService};
use kana_tee_core::keymaster::{KeymasterService, SoftwareKeymaster};
use kana_tee_core::keyring::KeyHierarchy;
use kana_tee_core::sealing::{AesGcmSealer, FileMasterKey, MasterKeyProvider, Sealer};
use kana_tee_core::{hex, KanaError, Result};

struct Configuration {
    state_dir: PathBuf,
    socket_path: PathBuf,
    selftest: bool,
}

impl Configuration {
    fn parse() -> std::result::Result<Self, String> {
        let mut state_dir = PathBuf::from("/data/vendor/kana-tee");
        let mut socket_path: Option<PathBuf> = None;
        let mut selftest = false;

        let mut args = env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--state-dir" => {
                    state_dir = PathBuf::from(args.next().ok_or("--state-dir needs a value")?);
                }
                "--socket" => {
                    socket_path = Some(PathBuf::from(args.next().ok_or("--socket needs a value")?));
                }
                "--selftest" => selftest = true,
                "--version" => {
                    println!("kanateed {}", env!("CARGO_PKG_VERSION"));
                    std::process::exit(0);
                }
                other => return Err(format!("unknown argument: {other}")),
            }
        }

        let socket_path = socket_path.unwrap_or_else(|| state_dir.join("control.sock"));
        Ok(Self {
            state_dir,
            socket_path,
            selftest,
        })
    }
}

struct Composition {
    api: KanaTeeApi,
    _crypto: Arc<dyn CryptoProvider>,
}

fn compose(state_dir: &Path) -> Result<Composition> {
    let crypto: Arc<dyn CryptoProvider> = Arc::new(KernelCrypto::new());

    let master_provider = FileMasterKey::new(state_dir.join("master.key"), crypto.clone());
    let master = master_provider.load_or_create()?;
    let hierarchy = KeyHierarchy::new(master, crypto.clone());

    let gatekeeper_key = hierarchy.derive("kana.gatekeeper.v1")?;
    let hat_key = hierarchy.derive("kana.hat.v1")?;
    let keymaster_key = hierarchy.derive("kana.keymaster.v1")?;

    let keymaster_sealer: Arc<dyn Sealer> =
        Arc::new(AesGcmSealer::new(crypto.clone(), keymaster_key));

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let hat: Arc<dyn HatService> =
        Arc::new(AuthTokenSigner::new(crypto.clone(), hat_key.clone()));
    let gatekeeper: Arc<dyn GateKeeperService> = Arc::new(SoftwareGatekeeper::new(
        crypto.clone(),
        gatekeeper_key,
        hat_key,
        clock,
        GatekeeperPolicy::default(),
    ));
    let keymaster: Arc<dyn KeymasterService> = Arc::new(SoftwareKeymaster::new(
        crypto.clone(),
        keymaster_sealer,
        state_dir.join("keys"),
    )?);

    Ok(Composition {
        api: KanaTeeApi::new(gatekeeper, keymaster, hat),
        _crypto: crypto,
    })
}

fn main() -> ExitCode {
    let config = match Configuration::parse() {
        Ok(config) => config,
        Err(message) => {
            eprintln!("kanateed: {message}");
            return ExitCode::from(2);
        }
    };

    match run(config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("kanateed: fatal: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(config: Configuration) -> Result<()> {
    if config.selftest {
        return selftest();
    }

    let composition = compose(&config.state_dir)?;
    let api = Arc::new(composition.api);

    if let Some(parent) = config.socket_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if config.socket_path.exists() {
        fs::remove_file(&config.socket_path)?;
    }
    let listener = UnixListener::bind(&config.socket_path)?;
    publish_socket_permissions(&config.state_dir, &config.socket_path)?;

    eprintln!(
        "kanateed: listening on {} (state {})",
        config.socket_path.display(),
        config.state_dir.display()
    );

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let api = api.clone();
                std::thread::spawn(move || {
                    if let Err(err) = serve_connection(stream, &api) {
                        eprintln!("kanateed: connection error: {err}");
                    }
                });
            }
            Err(err) => eprintln!("kanateed: accept error: {err}"),
        }
    }
    Ok(())
}

/// Sets socket access for the Gatekeeper/Keymaster HALs (which run as
/// `system`, gid 1000): state dir 0750 root:system, socket 0660 root:system.
#[cfg(target_os = "android")]
fn publish_socket_permissions(state_dir: &Path, socket_path: &Path) -> Result<()> {
    use std::os::unix::fs::chown;

    const AID_SYSTEM: u32 = 1000;
    fs::set_permissions(state_dir, fs::Permissions::from_mode(0o750))?;
    chown(state_dir, None, Some(AID_SYSTEM))?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660))?;
    chown(socket_path, None, Some(AID_SYSTEM))?;
    Ok(())
}

#[cfg(not(target_os = "android"))]
fn publish_socket_permissions(_state_dir: &Path, socket_path: &Path) -> Result<()> {
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn serve_connection(stream: UnixStream, api: &KanaTeeApi) -> Result<()> {
    let reader_stream = stream.try_clone()?;
    let reader = BufReader::new(reader_stream);
    let mut writer = stream;

    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<serde_json::Value>(&line) {
            Ok(request) => api.handle(&request),
            Err(err) => serde_json::json!({"ok": false, "error": format!("bad json: {err}")}),
        };
        serde_json::to_writer(&mut writer, &response)
            .map_err(|err| KanaError::Internal(err.to_string()))?;
        writer.write_all(b"\n")?;
        writer.flush()?;
    }
    Ok(())
}

fn selftest() -> Result<()> {
    let dir = env::temp_dir().join(format!("kanatee-selftest-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;

    let composition = compose(&dir)?;
    let api = composition.api;

    let enroll = api.handle(&serde_json::json!({
        "op": "gatekeeper.enroll",
        "uid": 0,
        "password_hex": hex::encode(b"1234"),
    }));
    let handle_hex = enroll["handle_hex"].as_str().unwrap_or("").to_string();
    if handle_hex.is_empty() {
        return Err(KanaError::Internal(format!("enroll failed: {enroll}")));
    }

    let verify = api.handle(&serde_json::json!({
        "op": "gatekeeper.verify",
        "uid": 0,
        "challenge": 42,
        "handle_hex": handle_hex,
        "password_hex": hex::encode(b"1234"),
    }));
    if verify["ok"] != serde_json::Value::Bool(true) {
        return Err(KanaError::Internal(format!("verify failed: {verify}")));
    }

    let issued = api.handle(&serde_json::json!({
        "op": "hat.issue",
        "authenticator_type": 2,
        "challenge": 99,
        "user_id": 0,
        "authenticator_id": 5,
        "timestamp_ms": 1234,
    }));
    let hat_token_hex = issued["token_hex"].as_str().unwrap_or("").to_string();
    let hat_verify = api.handle(&serde_json::json!({
        "op": "hat.verify",
        "token_hex": hat_token_hex,
    }));
    let hat_resign = api.handle(&serde_json::json!({
        "op": "hat.resign",
        "token_hex": hat_token_hex,
    }));

    let generated = api.handle(&serde_json::json!({
        "op": "keymaster.generate",
        "algorithm": "aes256gcm",
        "purposes": ["encrypt", "decrypt"],
    }));
    let key_id = generated["key_id"].as_str().unwrap_or("").to_string();
    let encrypted = api.handle(&serde_json::json!({
        "op": "keymaster.encrypt",
        "key_id": key_id,
        "aad_hex": hex::encode(b"aad"),
        "plaintext_hex": hex::encode(b"kana-tee"),
    }));
    let ciphertext_hex = encrypted["ciphertext_hex"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let decrypted = api.handle(&serde_json::json!({
        "op": "keymaster.decrypt",
        "key_id": key_id,
        "aad_hex": hex::encode(b"aad"),
        "ciphertext_hex": ciphertext_hex,
    }));
    let plain_hex = decrypted["plaintext_hex"].as_str().unwrap_or("");
    let ok = plain_hex == hex::encode(b"kana-tee")
        && verify["token_hex"]
            .as_str()
            .map(|t| !t.is_empty())
            .unwrap_or(false)
        && hat_verify["valid"] == serde_json::Value::Bool(true)
        && hat_resign["token_hex"]
            .as_str()
            .map(|t| t == hat_token_hex)
            .unwrap_or(false);
    if !ok {
        return Err(KanaError::Internal(format!(
            "selftest mismatch: verify={verify} decrypted={decrypted} hat_issue={issued} hat_verify={hat_verify} hat_resign={hat_resign}"
        )));
    }

    println!("selftest: OK (state dir {})", dir.display());
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
