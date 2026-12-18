use super::*;
use serde_json::json;

fn sample() -> serde_json::Value {
    let hash = "ab".repeat(32);
    json!({"schema":1,"app":"io.github.xiaoyumuxi.lumi","version":"1.2.3","root":"Lumi","platform":"Windows-x64",
          "files":[{"path":"Lumi.exe","mode":493,"size":128,"sha256":hash}],
          "full":{"name":"Lumi-1.2.3-Windows-x64.update.zip","size":256,"sha256":hash}})
}
#[test]
fn exact_bytes_and_domain_are_authenticated() {
    let key = SigningKey::from_bytes(&[1; 32]);
    let data = serde_json::to_vec_pretty(&sample()).unwrap();
    let packet = sign(&data, &key);
    assert!(verify_with(&packet, &key.verifying_key()).is_some());
    let mut envelope: Envelope = serde_json::from_slice(&packet).unwrap();
    assert_eq!(STANDARD.decode(&envelope.manifest).unwrap(), data);
    envelope.signature = STANDARD.encode(key.sign(&data).to_bytes());
    assert!(verify_with(
        &serde_json::to_vec(&envelope).unwrap(),
        &key.verifying_key()
    )
    .is_none());
    assert!(verify_with(&packet, &SigningKey::from_bytes(&[2; 32]).verifying_key()).is_none());
}
#[test]
fn refuse_malformed_manifest_even_when_signed() {
    let key = SigningKey::from_bytes(&[3; 32]);
    let mut doc = sample();
    for path in [
        "/root",
        "../escape",
        "Lumi.exe:stream",
        "dir/./a",
        "a\\b",
        "a//b",
    ] {
        doc["files"][0]["path"] = json!(path);
        assert!(verify_with(
            &sign(&serde_json::to_vec(&doc).unwrap(), &key),
            &key.verifying_key()
        )
        .is_none());
    }
    let mut doc = sample();
    let file = doc["files"][0].clone();
    doc["files"].as_array_mut().unwrap().push(file);
    assert!(verify_with(
        &sign(&serde_json::to_vec(&doc).unwrap(), &key),
        &key.verifying_key()
    )
    .is_none());
}
