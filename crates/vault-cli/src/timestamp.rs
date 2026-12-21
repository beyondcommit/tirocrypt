//! Minimal RFC 3161 TimeStampReq encoding / TimeStampResp status parsing.
//! Hand-rolled DER (no new dependencies) covering exactly the subset used
//! for audit anchoring: SHA-256 message imprint, nonce, certReq = TRUE.

fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 4);
    out.push(tag);
    der_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

fn der_integer_u64(v: u64) -> Vec<u8> {
    let mut bytes = v.to_be_bytes().to_vec();
    while bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 0x80 == 0 {
        bytes.remove(0);
    }
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    tlv(0x02, &bytes)
}

/// SHA-256 AlgorithmIdentifier: OID 2.16.840.1.101.3.4.2.1 + NULL.
fn sha256_algorithm_identifier() -> Vec<u8> {
    let oid = tlv(0x06, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]);
    let null = tlv(0x05, &[]);
    let mut content = oid;
    content.extend_from_slice(&null);
    tlv(0x30, &content)
}

/// Build a DER TimeStampReq for `digest` (32-byte SHA-256) with `nonce`.
pub fn build_timestamp_req(digest: &[u8; 32], nonce: u64) -> Vec<u8> {
    let mut imprint_content = sha256_algorithm_identifier();
    imprint_content.extend_from_slice(&tlv(0x04, digest));
    let imprint = tlv(0x30, &imprint_content);

    let mut content = der_integer_u64(1);
    content.extend_from_slice(&imprint);
    content.extend_from_slice(&der_integer_u64(nonce));
    content.extend_from_slice(&tlv(0x01, &[0xff]));
    tlv(0x30, &content)
}

/// Parse the PKIStatus integer from a DER TimeStampResp.
/// Returns 0 (granted) or 1 (grantedWithMods) on success statuses.
pub fn parse_timestamp_resp_status(der: &[u8]) -> Result<u8, String> {
    // TimeStampResp ::= SEQUENCE { SEQUENCE { INTEGER status, ... }, ... }
    let mut pos = 0usize;
    let read_tlv = |der: &[u8], pos: &mut usize| -> Result<(u8, usize, usize), String> {
        if *pos + 2 > der.len() {
            return Err("truncated DER".into());
        }
        let tag = der[*pos];
        let first = der[*pos + 1] as usize;
        let (len, hdr) = if first < 0x80 {
            (first, 2)
        } else if first == 0x81 && *pos + 3 <= der.len() {
            (der[*pos + 2] as usize, 3)
        } else if first == 0x82 && *pos + 4 <= der.len() {
            (((der[*pos + 2] as usize) << 8) | der[*pos + 3] as usize, 4)
        } else {
            return Err("unsupported DER length".into());
        };
        let start = *pos + hdr;
        if start + len > der.len() {
            return Err("DER length out of bounds".into());
        }
        *pos = start + len;
        Ok((tag, start, len))
    };

    let (tag, _, _) = read_tlv(der, &mut pos)?;
    if tag != 0x30 {
        return Err("TimeStampResp must be a SEQUENCE".into());
    }
    // Re-enter: outer content starts after its header; recompute by scanning.
    let outer_hdr_len = if der[1] < 0x80 {
        2
    } else if der[1] == 0x81 {
        3
    } else {
        4
    };
    let mut inner = outer_hdr_len;
    let (tag, _, _) = read_tlv(der, &mut inner)?;
    if tag != 0x30 {
        return Err("PKIStatusInfo must be a SEQUENCE".into());
    }
    let status_hdr_len = if der[outer_hdr_len + 1] < 0x80 {
        2
    } else if der[outer_hdr_len + 1] == 0x81 {
        3
    } else {
        4
    };
    let mut p = outer_hdr_len + status_hdr_len;
    let (tag, start, len) = read_tlv(der, &mut p)?;
    if tag != 0x02 || len == 0 || len > 2 {
        return Err("PKIStatus INTEGER missing".into());
    }
    Ok(der[start + len - 1])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_req_has_sha256_imprint_nonce_and_certreq() {
        let digest = [0xabu8; 32];
        let req = build_timestamp_req(&digest, 42);
        assert_eq!(req[0], 0x30, "outer SEQUENCE");
        // SHA-256 OID bytes must appear.
        let oid: [u8; 11] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
        assert!(req.windows(11).any(|w| w == oid), "missing sha256 OID");
        // Digest present as OCTET STRING payload.
        assert!(req.windows(32).any(|w| w == digest));
        // certReq BOOLEAN TRUE (01 01 ff) at the end.
        assert_eq!(&req[req.len() - 3..], &[0x01, 0x01, 0xff]);
        // version INTEGER 1 right after outer header.
        assert_eq!(&req[2..5], &[0x02, 0x01, 0x01]);
    }

    #[test]
    fn parses_granted_and_rejection_status() {
        // SEQUENCE { SEQUENCE { INTEGER 0 } }
        let granted = [0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00];
        assert_eq!(parse_timestamp_resp_status(&granted).unwrap(), 0);
        let rejection = [0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02];
        assert_eq!(parse_timestamp_resp_status(&rejection).unwrap(), 2);
        assert!(parse_timestamp_resp_status(&[0x31, 0x00]).is_err());
        assert!(parse_timestamp_resp_status(&[]).is_err());
    }
}
