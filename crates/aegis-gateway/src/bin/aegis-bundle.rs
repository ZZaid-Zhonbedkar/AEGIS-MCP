use aegis_gateway::config::{gateway_from_bundle, sign_payload, BundlePayload, SignedBundle};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand_core::OsRng;
use std::{collections::BTreeMap, env, fs, io, path::Path};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("keygen") => {
            let private = args.next().ok_or("missing private-key path")?;
            let public = args.next().ok_or("missing public-key path")?;
            keygen(&private, &public)?;
        }
        Some("sign") => {
            let payload = args.next().ok_or("missing payload path")?;
            let private = args.next().ok_or("missing private-key path")?;
            let key_id = args.next().ok_or("missing key id")?;
            let output = args.next().ok_or("missing output path")?;
            sign_bundle(&payload, &private, &key_id, &output)?;
        }
        Some("verify") => {
            let bundle = args.next().ok_or("missing bundle path")?;
            let keyring = args.next().ok_or("missing keyring path")?;
            verify_bundle(&bundle, &keyring)?;
        }
        Some("keyring-add") => {
            let keyring = args.next().ok_or("missing keyring path")?;
            let key_id = args.next().ok_or("missing key id")?;
            let public = args.next().ok_or("missing public-key path")?;
            update_keyring(&keyring, &key_id, &public, false)?;
        }
        Some("keyring-revoke") => {
            let keyring = args.next().ok_or("missing keyring path")?;
            let key_id = args.next().ok_or("missing key id")?;
            update_keyring(&keyring, &key_id, "", true)?;
        }
        _ => {
            eprintln!("usage: aegis-bundle <keygen|sign|verify|keyring-add|keyring-revoke> ...");
            return Err("invalid command".into());
        }
    }
    Ok(())
}

fn keygen(private: &str, public: &str) -> io::Result<()> {
    let key = SigningKey::generate(&mut OsRng);
    write_secret(private, &B64.encode(key.to_bytes()))?;
    fs::write(public, B64.encode(key.verifying_key().to_bytes()))?;
    println!("generated Ed25519 keypair; public key: {}", public);
    Ok(())
}
fn sign_bundle(
    payload_path: &str,
    private_path: &str,
    key_id: &str,
    output: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let payload: BundlePayload = serde_json::from_slice(&fs::read(payload_path)?)?;
    let raw = B64.decode(fs::read_to_string(private_path)?.trim())?;
    let bytes: [u8; 32] = raw.try_into().map_err(|_| "private key must be 32 bytes")?;
    let bundle = sign_payload(payload, key_id.to_owned(), &SigningKey::from_bytes(&bytes))?;
    fs::write(output, serde_json::to_vec_pretty(&bundle)?)?;
    println!("signed bundle: {}", output);
    Ok(())
}
fn verify_bundle(bundle_path: &str, keyring_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let bundle = SignedBundle::parse(&fs::read(bundle_path)?)?;
    let entries: BTreeMap<String, String> = serde_json::from_slice(&fs::read(keyring_path)?)?;
    let mut keys = std::collections::HashMap::new();
    for (id, value) in entries {
        let bytes: [u8; 32] = B64
            .decode(value)?
            .try_into()
            .map_err(|_| "public key must be 32 bytes")?;
        keys.insert(id, VerifyingKey::from_bytes(&bytes)?);
    }
    let verified = gateway_from_bundle(&bundle, &keys)?;
    println!(
        "verified bundle key={} tools={}",
        bundle.key_id,
        verified.firewall.tool_names().len()
    );
    Ok(())
}
fn update_keyring(
    path: &str,
    key_id: &str,
    public_path: &str,
    revoke: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut entries: BTreeMap<String, String> = if Path::new(path).exists() {
        serde_json::from_slice(&fs::read(path)?)?
    } else {
        BTreeMap::new()
    };
    if revoke {
        if entries.remove(key_id).is_none() {
            return Err("key id is not present".into());
        }
    } else {
        entries.insert(
            key_id.to_owned(),
            fs::read_to_string(public_path)?.trim().to_owned(),
        );
    }
    fs::write(path, serde_json::to_vec_pretty(&entries)?)?;
    Ok(())
}
fn write_secret(path: &str, value: &str) -> io::Result<()> {
    fs::write(path, value)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
