//! `vessel push`: upload an image to a container registry, optionally signing
//! the manifest with an ed25519 key.

use anyhow::Result;
use serde_json::json;

use vessel_image::config::RegistryConfig;
use vessel_image::pull::push;
use vessel_image::reference::normalize_reference;
use vessel_image::signing::SigningKey;
use vessel_image::store::ImageStore;

pub fn execute(image: &str, sign: bool, _json_output: bool) -> Result<()> {
    let store = ImageStore::open_default()?;
    let mut config = RegistryConfig::load()?;
    let reference = normalize_reference(image)?;

    let signing_key = if sign {
        Some(SigningKey::generate().unwrap())
    } else {
        None
    };

    if let Some(ref key) = signing_key {
        let pem = key.public_key_pem();
        config.trust_key(reference.registry(), &pem)?;
    }

    let result = push(&store, &reference, &config, &None, signing_key.as_ref())?;

    if _json_output {
        let output = json!({
            "reference": result.reference,
            "manifest_digest": result.manifest_digest,
            "config_digest": result.config_digest,
            "pushed_layers": result.pushed_layers,
            "total_layers": result.total_layers,
            "signed": sign,
        });
        println!("{}", serde_json::to_string(&output)?);
    } else {
        println!(
            "Pushed {} ({} layers){}",
            result.reference,
            result.pushed_layers,
            if sign { " (signed)" } else { "" }
        );
    }
    Ok(())
}
