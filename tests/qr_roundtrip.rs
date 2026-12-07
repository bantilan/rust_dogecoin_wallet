//! QR round-trip validation against the independent `rxing` decoder (ZXing
//! port). Our encoder is hand-rolled; these tests prove its output is real,
//! standards-compliant QR — not just self-consistent.
//!
//! Rules enforced here: byte-equal payload recovery, multiple versions and
//! scales, quiet-zone + module-geometry checks, tamper sensitivity, and
//! malformed-input handling. Nothing here touches the network.

use rust_dogecoin_wallet::api::qr;
use rust_dogecoin_wallet::config::Network;
use rust_dogecoin_wallet::wallet::p2pkh_address;

/// Deterministic valid P2PKH addresses (checksum computed, always valid).
fn test_addresses() -> (String, String) {
    let testnet = p2pkh_address(&[0x02u8; 33], Network::Testnet.p2pkh_prefix()).unwrap();
    let mainnet = p2pkh_address(&[0x03u8; 33], Network::Mainnet.p2pkh_prefix()).unwrap();
    assert_eq!(testnet.len(), 34);
    assert_eq!(mainnet.len(), 34);
    (testnet, mainnet)
}

/// Decode grayscale pixels with the independent rxing decoder.
fn rxing_decode(pixels: &[u8], dim: u32) -> Result<String, String> {
    use rxing::common::HybridBinarizer;
    use rxing::qrcode::QRCodeReader;
    use rxing::{BinaryBitmap, Luma8Source, Reader};
    let source =
        Luma8Source::new_with_slice(pixels, dim, dim).map_err(|e| format!("luma: {e:?}"))?;
    let mut bitmap = BinaryBitmap::new(HybridBinarizer::new(source));
    let result = QRCodeReader::new()
        .decode(&mut bitmap)
        .map_err(|e| format!("rxing: {e:?}"))?;
    Ok(result.getText().to_string())
}

/// Decode PNG file bytes: real file round-trip through the `png` decoder.
fn rxing_decode_png(png_bytes: &[u8]) -> Result<String, String> {
    use std::io::Cursor;
    let decoder = png::Decoder::new(Cursor::new(png_bytes));
    let mut reader = decoder.read_info().map_err(|e| format!("png info: {e}"))?;
    let frame_len = reader
        .output_buffer_size()
        .ok_or_else(|| "png frame size unknown".to_string())?;
    let mut buf = vec![0u8; frame_len];
    let info = reader
        .next_frame(&mut buf)
        .map_err(|e| format!("png frame: {e}"))?;
    assert_eq!(info.width, info.height, "png must be square");
    assert_eq!(info.color_type, png::ColorType::Grayscale);
    assert_eq!(info.bit_depth, png::BitDepth::Eight);
    rxing_decode(&buf, info.width)
}

fn payload_cases() -> Vec<(String, &'static str)> {
    let (testnet, mainnet) = test_addresses();
    vec![
        (testnet.clone(), "raw testnet address (V3-M)"),
        (mainnet.clone(), "raw mainnet address (V3-M)"),
        (format!("dogecoin:{testnet}"), "payment URI bare (V4-M)"),
        (
            format!("dogecoin:{testnet}?amount=10"),
            "payment URI with amount (V4/V5-M)",
        ),
        ("ntest".to_string(), "short text (V1-M)"),
        ("A".repeat(26), "V2-M ceiling"),
        ("A".repeat(42), "V3-M ceiling"),
        ("A".repeat(62), "V4-M ceiling"),
        ("A".repeat(84), "V5-M ceiling, multi-block"),
    ]
}

#[test]
fn rxing_recovers_every_payload_at_every_scale() {
    for (payload, label) in payload_cases() {
        let matrix =
            qr::encode(payload.as_bytes()).unwrap_or_else(|e| panic!("encode {label}: {e}"));
        assert_eq!(matrix.level, qr::EcLevel::M, "{label}: must default to M");
        // Scales 2+ only: 1px modules are below any real detector's
        // pattern sampling (rxing NotFound), shipped minimum is auto-512.
        for scale in [2u32, 3, 6, qr::auto_scale(&matrix)] {
            let (pixels, dim) = qr::render_pixels(&matrix, scale);
            let back = rxing_decode(&pixels, dim)
                .unwrap_or_else(|e| panic!("rxing {label} @{scale}x: {e}"));
            assert_eq!(
                back.as_bytes(),
                payload.as_bytes(),
                "{label} @{scale}x mismatch"
            );
        }
    }
}

#[test]
fn rxing_recovers_png_file_bytes() {
    for (payload, label) in payload_cases() {
        let matrix = qr::encode(payload.as_bytes()).unwrap();
        let scale = qr::auto_scale(&matrix);
        let png = qr::to_png(&matrix, scale).expect("png encodes");
        assert!(png.len() > 100, "{label}: suspiciously small png");
        let back = rxing_decode_png(&png).unwrap_or_else(|e| panic!("rxing png {label}: {e}"));
        assert_eq!(back.as_bytes(), payload.as_bytes(), "{label} png mismatch");
    }
}

#[test]
fn rxing_recovers_legacy_level_l() {
    let (testnet, _) = test_addresses();
    let matrix = qr::encode_with_level(testnet.as_bytes(), qr::EcLevel::L).unwrap();
    let (pixels, dim) = qr::render_pixels(&matrix, 4);
    let back = rxing_decode(&pixels, dim).expect("rxing decodes level L");
    assert_eq!(back, testnet);
}

#[test]
fn quiet_zone_is_exactly_four_white_modules() {
    for (payload, _) in payload_cases() {
        let matrix = qr::encode(payload.as_bytes()).unwrap();
        for scale in [1u32, 5] {
            let (pixels, dim) = qr::render_pixels(&matrix, scale);
            let dim = dim as usize;
            let border = 4 * scale as usize;
            // Border ring pure white.
            for y in 0..dim {
                for x in 0..dim {
                    if x < border || y < border || x >= dim - border || y >= dim - border {
                        assert_eq!(pixels[y * dim + x], 255, "quiet zone dirty");
                    }
                }
            }
            // ...but the row just inside the border has dark modules
            // (proves the zone is exactly 4, not more).
            let inner = border;
            let has_dark = (0..dim).any(|x| pixels[inner * dim + x] == 0);
            assert!(has_dark, "quiet zone larger than 4 modules?");
        }
    }
}

#[test]
fn auto_scale_guarantees_512px_integer_modules() {
    for len in [1usize, 14, 26, 34, 42, 43, 62, 63, 84] {
        let matrix = qr::encode(&vec![b'Q'; len]).unwrap();
        let scale = qr::auto_scale(&matrix);
        let px = qr::total_modules(&matrix) * scale;
        assert!(px >= 512, "len {len}: {px}px < 512");
        assert!((1..=20).contains(&scale), "len {len}: scale {scale}");
        // SVG carries the same square geometry.
        let svg = qr::to_svg(&matrix, scale);
        assert!(
            svg.contains(&format!("width=\"{px}\" height=\"{px}\"")),
            "len {len}"
        );
        assert!(
            svg.contains(&format!("viewBox=\"0 0 {px} {px}\"")),
            "len {len}"
        );
    }
}

#[test]
fn tampered_code_is_rejected() {
    // Destroy a deterministic 10x10 module block in the data region (~18%
    // of V3-M data modules, past M's ~15% recovery): the independent
    // decoder must fail, proving the round-trip above is sensitive.
    let (testnet, _) = test_addresses();
    let matrix = qr::encode(testnet.as_bytes()).unwrap();
    assert_eq!(matrix.version, 3);
    let mut damaged = matrix.clone();
    for row in damaged.modules.iter_mut().take(22).skip(12) {
        for slot in row.iter_mut().take(22).skip(12) {
            *slot = false;
        }
    }
    let (pixels, dim) = qr::render_pixels(&damaged, 4);
    assert!(
        rxing_decode(&pixels, dim).is_err(),
        "rxing decoded a destroyed code (test blind?)"
    );
}

#[test]
fn malformed_inputs_fail_cleanly() {
    // Truncated PNG: decoder error, never a panic.
    let (testnet, _) = test_addresses();
    let matrix = qr::encode(testnet.as_bytes()).unwrap();
    let png = qr::to_png(&matrix, 4).unwrap();
    assert!(rxing_decode_png(&png[..png.len() / 2]).is_err());
    assert!(rxing_decode_png(b"definitely not a png file....").is_err());
    // All-white image: no code found, clean error.
    let blank = vec![255u8; 200 * 200];
    assert!(rxing_decode(&blank, 200).is_err());
    // Oversize payload refused before encoding.
    assert!(qr::encode(&[b'Q'; 85]).is_err());
    assert!(qr::encode(&[b'Q'; 84]).is_ok());
}
