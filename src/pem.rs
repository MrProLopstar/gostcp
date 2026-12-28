//! Minimal PEM encoder/decoder.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

pub fn encode(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {}-----\n", label);
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {}-----\n", label));
    out
}

/// Decode all PEM blocks: returns (label, der).
pub fn decode_all(text: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            let label = rest
                .strip_suffix("-----")
                .ok_or_else(|| "PEM: malformed begin line".to_string())?
                .to_string();
            let mut body = String::new();
            let mut closed = false;
            for l in lines.by_ref() {
                let l = l.trim();
                if l == format!("-----END {}-----", label) {
                    closed = true;
                    break;
                }
                body.push_str(l);
            }
            if !closed {
                return Err("PEM: missing END line".into());
            }
            let der = STANDARD
                .decode(body.as_bytes())
                .map_err(|e| format!("PEM: bad base64: {}", e))?;
            out.push((label, der));
        }
    }
    if out.is_empty() {
        return Err("PEM: no blocks found".into());
    }
    Ok(out)
}

/// Accepts either PEM or raw DER; returns the DER bytes.
pub fn der_or_pem(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.starts_with(b"-----BEGIN") {
        let text = std::str::from_utf8(data).map_err(|_| "PEM: not UTF-8".to_string())?;
        let blocks = decode_all(text)?;
        Ok(blocks.into_iter().next().unwrap().1)
    } else {
        Ok(data.to_vec())
    }
}
