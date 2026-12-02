//! Real TLS peer + thin Rust/C ABI consumer. No TEE provenance is asserted.
use confido_client::session_binding::{BindingError, SessionBinding, TlsContext};
use ring::{
    digest,
    signature::{Ed25519KeyPair, KeyPair},
};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
const PROFILE: &str = "confido-binding-fixture-v1";
const LABEL: &str = "EXPORTER-confido-binding-fixture-v1";

fn connection(
    listener: &TcpListener,
    server: Arc<rustls::ServerConfig>,
    origin: &str,
    key: &Ed25519KeyPair,
    certificate: &[u8],
    approved: bool,
) -> usize {
    let (socket, _) = listener.accept().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut stream =
        rustls::StreamOwned::new(rustls::ServerConnection::new(server).unwrap(), socket);
    let mut request = String::new();
    BufReader::new(&mut stream).read_line(&mut request).unwrap();
    let request: serde_json::Value = serde_json::from_str(&request).unwrap();
    assert_eq!(request["profile"], PROFILE);
    // Independent peer transcript. Only the consumer calls Confido's functions.
    let challenge: Vec<u8> = serde_json::from_value(request["challenge"].clone()).unwrap();
    let context = serde_json::to_vec(&(PROFILE, "server", origin, &challenge)).unwrap();
    let exporter = stream
        .conn
        .export_keying_material([0u8; 32], LABEL.as_bytes(), Some(&context))
        .unwrap();
    let mut hash = digest::Context::new(&digest::SHA256);
    hash.update(PROFILE.as_bytes());
    hash.update(&challenge);
    hash.update(&exporter);
    hash.update(digest::digest(&digest::SHA256, certificate).as_ref());
    let commitment = hash.finish().as_ref().to_vec();
    let signed = serde_json::to_vec(&(PROFILE, &commitment, approved)).unwrap();
    let response=serde_json::to_vec(&serde_json::json!({"profile":PROFILE,"binding":commitment,"approved":approved,"signature":key.sign(&signed).as_ref()})).unwrap();
    stream.write_all(&response).unwrap();
    stream.write_all(b"\n").unwrap();
    stream.flush().unwrap();
    let mut dispatch = [0];
    stream.read_exact(&mut dispatch).unwrap();
    usize::from(dispatch[0] == b'P')
}

#[test]
#[ignore = "requires CONFIDO_BINDING_LIBRARY; run scripts/check_binding.py"]
fn actual_tls_connections_native_binding_and_caller_attempt_lifetime() {
    let library = std::env::var("CONFIDO_BINDING_LIBRARY").expect("select built native library");
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let certificate = cert.cert.der().clone();
    let private =
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], private)
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    let client = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let key = Ed25519KeyPair::from_pkcs8(
        Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
            .unwrap()
            .as_ref(),
    )
    .unwrap();
    let verifier = Arc::new(
        SessionBinding::new(
            Path::new(&library),
            key.public_key().as_ref().try_into().unwrap(),
        )
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let origin = format!("https://localhost:{}", address.port());
    let server_origin = origin.clone();
    let protected = Arc::new(AtomicUsize::new(0));
    let seen = protected.clone();
    let peer = std::thread::spawn(move || {
        for approved in [true, true, false, true, true] {
            let count = connection(
                &listener,
                Arc::new(server.clone()),
                &server_origin,
                &key,
                certificate.as_ref(),
                approved,
            );
            seen.fetch_add(count, Ordering::SeqCst);
        }
    });
    let mut first = None;
    for (index, challenge) in [1u8, 7, 8, 9, 10].into_iter().enumerate() {
        let plan = verifier.prepare(&origin, [challenge; 32]).unwrap();
        let mut socket = TcpStream::connect(address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut conn = rustls::ClientConnection::new(client.clone(), name).unwrap();
        while conn.is_handshaking() {
            conn.complete_io(&mut socket).unwrap();
        }
        let exporter = conn
            .export_keying_material(
                [0u8; 32],
                plan.exporter.label.as_bytes(),
                Some(&plan.exporter.context),
            )
            .unwrap();
        let cert = conn.peer_certificates().unwrap()[0].as_ref().to_vec();
        let mut stream = rustls::StreamOwned::new(conn, socket);
        stream.write_all(&plan.request_body).unwrap();
        stream.write_all(b"\n").unwrap();
        stream.flush().unwrap();
        let mut response = String::new();
        BufReader::new(&mut stream)
            .read_line(&mut response)
            .unwrap();
        let response = response.trim_end().as_bytes();
        let tls = || TlsContext {
            negotiated_version: 0x0304,
            exporter: &exporter,
            peer_certificate_der: &cert,
        };
        let deadline = if index == 3 {
            Instant::now()
        } else {
            Instant::now() + Duration::from_secs(30)
        };
        let mut cancelled = false;
        let result = if index == 4 {
            // The native result is delivered after owner cancellation. No native
            // cancellation or replay cache is inferred from a successful check.
            let (checked_tx, checked_rx) = std::sync::mpsc::channel();
            let (deliver_tx, deliver_rx) = std::sync::mpsc::channel();
            let verifier = verifier.clone();
            let state = plan.state.clone();
            let cert = cert.clone();
            let response = response.to_vec();
            let work = std::thread::spawn(move || {
                let result = verifier.complete(
                    &state,
                    TlsContext {
                        negotiated_version: 0x0304,
                        exporter: &exporter,
                        peer_certificate_der: &cert,
                    },
                    &response,
                );
                checked_tx.send(()).unwrap();
                deliver_rx.recv().unwrap();
                result
            });
            checked_rx.recv().unwrap();
            cancelled = true;
            deliver_tx.send(()).unwrap();
            work.join().unwrap()
        } else {
            verifier.complete(&plan.state, tls(), response)
        };
        if index == 2 {
            assert_eq!(result, Err(BindingError::Rejected));
        } else {
            assert_eq!(result.as_ref().unwrap().profile(), PROFILE);
        }
        if index == 0 {
            assert_eq!(verifier.complete(&plan.state, tls(), response), result);
            let mut tampered: serde_json::Value = serde_json::from_slice(response).unwrap();
            tampered["approved"] = serde_json::json!(false);
            assert_eq!(
                verifier.complete(&plan.state, tls(), &serde_json::to_vec(&tampered).unwrap()),
                Err(BindingError::InvalidSignature)
            );
            tampered["profile"] = serde_json::json!("other-protocol");
            assert_eq!(
                verifier.complete(&plan.state, tls(), &serde_json::to_vec(&tampered).unwrap()),
                Err(BindingError::UnsupportedProfile)
            );
            let wrong_key = SessionBinding::new(Path::new(&library), [0; 32]).unwrap();
            assert_eq!(
                wrong_key.complete(&plan.state, tls(), response),
                Err(BindingError::InvalidSignature)
            );
            first = Some((
                plan.state.clone(),
                exporter,
                cert.clone(),
                response.to_vec(),
            ));
        }
        if index == 1 {
            let (state, old_exporter, old_cert, old_response) = first.as_ref().unwrap();
            assert_eq!(old_cert, &cert);
            assert_ne!(old_exporter, &exporter);
            assert_eq!(
                verifier.complete(state, tls(), old_response),
                Err(BindingError::BindingMismatch)
            );
            assert_eq!(
                verifier.complete(&plan.state, tls(), old_response),
                Err(BindingError::BindingMismatch)
            );
        }
        // This consumer owns one attempt and this exact connection. It applies
        // deadline/cancellation after native completion, before protected bytes.
        let allow = result.is_ok() && !cancelled && Instant::now() < deadline;
        assert_eq!(allow, index < 2);
        stream.write_all(if allow { b"P" } else { b"N" }).unwrap();
        stream.flush().unwrap();
    }
    peer.join().unwrap();
    assert_eq!(protected.load(Ordering::SeqCst), 2);
}
