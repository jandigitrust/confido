//! Explicit producer collection, native/service appraisal and EAR admission.
use confido_client::{confido, NativeEngine, Result};
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
};
fn read(path: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take((confido::MAX_TOKEN + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > confido::MAX_TOKEN {
        return Err("file size limit".into());
    }
    Ok(bytes)
}
fn http_client(ca: &str, identity: &str) -> Result<confido_client::HttpsClient> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    confido_client::HttpsClient::new(
        reqwest::Client::builder()
            .add_root_certificate(reqwest::Certificate::from_pem(&read(ca)?)?)
            .identity(reqwest::Identity::from_pem(&read(identity)?)?),
        std::time::Duration::from_secs(30),
    )
}
pub async fn run_cli(args: &[String]) -> Result<i32> {
    let command = args.get(1).map(String::as_str).unwrap_or("");
    if command == "build-info" {
        println!("{}", confido::build_info());
        return Ok(0);
    }
    if command == "selection-native" && args.len() == 4 {
        let engine = NativeEngine::new(Path::new(&args[2]), &read(&args[3])?)?;
        println!("{}", serde_json::to_string(&engine.selection()?)?);
        return Ok(0);
    }
    if command == "prepare" && args.len() == 9 {
        let e = confido::Expectation::for_request(
            args[2].parse()?,
            &read(&args[3])?,
            &read(&args[4])?,
            &args[5],
            &args[6],
            args[7].parse()?,
            args[8].parse()?,
        )?;
        println!("{}", serde_json::to_string(&e)?);
        return Ok(0);
    }
    if command == "prepare-wire" && args.len() == 8 {
        let raw = confido::snapshot_request_from_wire(
            args[2].parse()?,
            &read(&args[3])?,
            &read(&args[4])?,
            &read(&args[5])?,
            &args[6],
            &args[7],
        )?;
        std::io::stdout().write_all(&raw)?;
        return Ok(0);
    }
    if command == "collect" && args.len() == 10 {
        let client = http_client(&args[8], &args[9])?;
        let raw = confido_client::collect_snapshot(
            args[2].parse()?,
            &client,
            &args[3],
            &read(&args[4])?,
            &read(&args[5])?,
            &args[6],
            &args[7],
        )
        .await?;
        std::io::stdout().write_all(&raw)?;
        return Ok(0);
    }
    let admitted = if command == "admit" && args.len() == 5 {
        confido::admit_result(
            &read(&args[2])?,
            &read(&args[3])?,
            &serde_json::from_slice(&read(&args[4])?)?,
            confido_client::now_unix()?,
        )?
    } else if command == "appraise-native" && args.len() == 7 {
        let engine = NativeEngine::new(Path::new(&args[2]), &read(&args[3])?)?;
        engine.appraise(
            &read(&args[4])?,
            &read(&args[5])?,
            &serde_json::from_slice(&read(&args[6])?)?,
        )?
    } else if command == "appraise-remote" && args.len() == 8 {
        let client = http_client(&args[6], &args[7])?;
        confido_client::appraise_remote(
            &client,
            &args[2],
            &read(&args[3])?,
            &read(&args[4])?,
            &serde_json::from_slice(&read(&args[5])?)?,
        )
        .await?
    } else {
        return Err("v0.3 commands: build-info; selection-native LIB CONFIG; prepare-wire CONTEXT WIRE TABLE NONCE MATERIAL MODEL; collect CONTEXT ENDPOINT NONCE TABLE MATERIAL MODEL CA IDENTITY; prepare CONTEXT REQUEST NONCE MATERIAL MODEL FROM TO; admit TOKEN KEY EXPECTATION; appraise-native LIB CONFIG REQUEST KEY EXPECTATION; appraise-remote ENDPOINT REQUEST KEY EXPECTATION CA IDENTITY.".into());
    };
    println!("{}", serde_json::to_string(&admitted)?);
    Ok(0)
}
