//! Minimal QR Code encoder (byte mode, ECC level L, versions 1–5).
//!
//! Purpose: render a scannable QR for a wallet address on the Receive page
//! without third-party services (which would leak the address) or new crates.
//! Only what that needs is implemented:
//!
//! - Byte mode, error-correction level L, auto version 1–5 (single data
//!   block: capacities 19/34/55/80/108 data codewords, ECC 7/10/15/20/26).
//! - A Dogecoin address (~34 chars) lands on version 3 (29×29).
//! - Mask auto-select over all 8 patterns with the standard penalty rules.
//!
//! Layout facts implemented (ISO 18004 / Thonky tutorial): finder + separator
//! + timing patterns, alignment patterns for V2–V5, format info as
//! BCH(15,5) masked with 0x5412 in both copies, zigzag data placement
//! skipping column 6, unmasked zero remainder bits, dark module at
//! (4V+9, 8).

use std::fmt;

/// QR matrix: `size × size` booleans, `true` = dark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMatrix {
    pub version: u8,
    pub size: usize,
    pub modules: Vec<Vec<bool>>,
}

impl QrMatrix {
    pub fn get(&self, row: usize, col: usize) -> bool {
        self.modules[row][col]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QrError {
    TextTooLong { len: usize, max: usize },
}

impl fmt::Display for QrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TextTooLong { len, max } => {
                write!(f, "text too long for QR versions 1-5: {len} > {max} bytes")
            }
        }
    }
}

impl std::error::Error for QrError {}

// Version tables (index = version): data codewords, ECC codewords per block.
const DATA_CODEWORDS: [usize; 6] = [0, 19, 34, 55, 80, 108];
const ECC_CODEWORDS: [usize; 6] = [0, 7, 10, 15, 20, 26];
const MAX_BYTES: usize = 106; // fits version 5: 12 + 8*106 <= 108*8

// --- GF(256) with 0x11D (x^8+x^4+x^3+x^2+1), generator 2 ---

fn gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    for i in 0..255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11D;
        }
    }
    for i in 255..512 {
        exp[i] = exp[i - 255];
    }
    (exp, log)
}

fn gf_mul(a: u8, b: u8, exp: &[u8; 512], log: &[u8; 256]) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    exp[(log[a as usize] as usize + log[b as usize] as usize) % 255]
}

/// Reed–Solomon ECC bytes for `data` (nsym parity symbols, single block).
fn rs_ecc(data: &[u8], nsym: usize, exp: &[u8; 512], log: &[u8; 256]) -> Vec<u8> {
    // Generator polynomial: product_{i=0..nsym}(x - a^i), coefficients ascending.
    let mut gen = vec![1u8];
    for i in 0..nsym {
        let mut next = vec![0u8; gen.len() + 1];
        for (j, &g) in gen.iter().enumerate() {
            next[j] ^= gf_mul(g, exp[i], exp, log);
            next[j + 1] ^= g;
        }
        gen = next;
    }
    // Long division needs the generator in descending order excluding the
    // leading x^nsym coefficient (1): divisor[j] = gen[nsym-1-j].
    let mut divisor = vec![0u8; nsym];
    for j in 0..nsym {
        divisor[j] = gen[nsym - 1 - j];
    }
    // Polynomial long division: shift register over data + nsym zeros.
    let mut res = vec![0u8; nsym];
    for &d in data {
        let factor = d ^ res[0];
        res.remove(0);
        res.push(0);
        for (j, r) in res.iter_mut().enumerate() {
            *r ^= gf_mul(divisor[j], factor, exp, log);
        }
    }
    res
}

/// RS syndromes: all zero iff `codewords` (data + ECC) is a valid codeword.
#[cfg(test)]
fn rs_syndromes(codewords: &[u8], nsym: usize, exp: &[u8; 512], log: &[u8; 256]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nsym);
    for i in 0..nsym {
        let mut s = 0u8;
        for &c in codewords {
            s = gf_mul(s, exp[i], exp, log) ^ c;
        }
        out.push(s);
    }
    out
}

// --- Format info: BCH(15,5), mask 0x5412 ---

/// 15-bit format value for (EC level bits, mask). L = 0b01.
fn format_bits(ec_level: u8, mask: u8) -> u16 {
    let data = ((ec_level as u16 & 0x3) << 3) | (mask as u16 & 0x7);
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ (((rem >> 9) & 1) * 0x537);
    }
    ((data << 10) | (rem & 0x3FF)) ^ 0x5412
}

fn get_bit(x: u16, i: u8) -> bool {
    (x >> i) & 1 == 1
}

// --- Mask patterns ---

fn mask_condition(mask: u8, row: usize, col: usize) -> bool {
    let (r, c) = (row as u32, col as u32);
    match mask {
        0 => (r + c) % 2 == 0,
        1 => r % 2 == 0,
        2 => c % 3 == 0,
        3 => (r + c) % 3 == 0,
        4 => (r / 2 + c / 3) % 2 == 0,
        5 => (r * c) % 2 + (r * c) % 3 == 0,
        6 => ((r * c) % 2 + (r * c) % 3) % 2 == 0,
        _ => ((r + c) % 2 + (r * c) % 3) % 2 == 0,
    }
}

// --- Encoder ---

fn pick_version(len: usize) -> Result<u8, QrError> {
    if len > MAX_BYTES {
        return Err(QrError::TextTooLong {
            len,
            max: MAX_BYTES,
        });
    }
    for v in 1u8..=5u8 {
        let capacity_bits = DATA_CODEWORDS[v as usize] * 8;
        if 4 + 8 + 8 * len <= capacity_bits {
            return Ok(v);
        }
    }
    Err(QrError::TextTooLong {
        len,
        max: MAX_BYTES,
    })
}

fn build_data_codewords(text: &[u8], version: u8) -> Vec<u8> {
    let capacity = DATA_CODEWORDS[version as usize];
    let mut bits: Vec<bool> = Vec::with_capacity(capacity * 8);
    // Mode 0100 (byte), then 8-bit count (versions 1-9).
    for i in (0..4).rev() {
        bits.push((0b0100 >> i) & 1 == 1);
    }
    for i in (0..8).rev() {
        bits.push(((text.len() as u16) >> i) & 1 == 1);
    }
    for &b in text {
        for i in (0..8).rev() {
            bits.push((b >> i) & 1 == 1);
        }
    }
    // Terminator (up to 4 zeros), byte align, pad bytes.
    let cap_bits = capacity * 8;
    for _ in 0..4.min(cap_bits.saturating_sub(bits.len())) {
        bits.push(false);
    }
    while bits.len() % 8 != 0 {
        bits.push(false);
    }
    let mut out: Vec<u8> = bits
        .chunks(8)
        .map(|c| c.iter().fold(0u8, |a, &b| (a << 1) | b as u8))
        .collect();
    let mut pad = 0xECu8;
    while out.len() < capacity {
        out.push(pad);
        pad = if pad == 0xEC { 0x11 } else { 0xEC };
    }
    out
}

struct Canvas {
    size: usize,
    modules: Vec<Vec<bool>>,
    function: Vec<Vec<bool>>,
}

impl Canvas {
    fn new(size: usize) -> Self {
        Self {
            size,
            modules: vec![vec![false; size]; size],
            function: vec![vec![false; size]; size],
        }
    }

    fn set_function(&mut self, row: usize, col: usize, dark: bool) {
        self.modules[row][col] = dark;
        self.function[row][col] = true;
    }

    fn finder(&mut self, top: usize, left: usize) {
        for dy in 0..7 {
            for dx in 0..7 {
                let edge = dy == 0 || dy == 6 || dx == 0 || dx == 6;
                let core = (2..=4).contains(&dy) && (2..=4).contains(&dx);
                self.set_function(top + dy, left + dx, edge || core);
            }
        }
        // Separator ring (light).
        for i in 0..8 {
            let (r1, c1) = (top + 7, left + i);
            if r1 < self.size && c1 < self.size {
                self.set_function(r1, c1, false);
            }
            let (r2, c2) = (top + i, left + 7);
            if r2 < self.size && c2 < self.size {
                self.set_function(r2, c2, false);
            }
        }
        // The separator writes (top+7, left+7) twice; harmless.
        // Top finders also need the separator on the inner side; the loops
        // above cover row top+7 / col left+7 which is exactly the inner edge.
    }

    fn timing(&mut self) {
        for i in 8..self.size - 8 {
            self.set_function(6, i, i % 2 == 0);
            self.set_function(i, 6, i % 2 == 0);
        }
    }

    fn alignment(&mut self, center_row: usize, center_col: usize) {
        for dy in 0..5 {
            for dx in 0..5 {
                let edge = dy == 0 || dy == 4 || dx == 0 || dx == 4;
                let center = dy == 2 && dx == 2;
                self.set_function(center_row - 2 + dy, center_col - 2 + dx, edge || center);
            }
        }
    }

    fn draw_function_patterns(&mut self, version: u8) {
        let n = self.size;
        self.finder(0, 0);
        self.finder(0, n - 7);
        self.finder(n - 7, 0);
        // Outer separators: left of the top-right finder and above the
        // bottom-left finder, INCLUDING the (7, n-8) / (n-8, 7) corners.
        // (Inner separators come from finder() itself; top-left has no outer edge.)
        for i in 0..8 {
            self.set_function(i, n - 8, false);
            self.set_function(n - 8, i, false);
        }
        self.timing();
        // Alignment centers for V2-V5 (single pattern each, no finder overlap).
        let pos: u8 = match version {
            1 => 0,
            2 => 18,
            3 => 22,
            4 => 26,
            _ => 30,
        };
        if pos != 0 {
            self.alignment(pos as usize, pos as usize);
        }
        // Dark module.
        self.set_function(4 * version as usize + 9, 8, true);
        // Reserve both format-info areas.
        for i in 0..6 {
            self.set_function(8, i, false);
            self.set_function(i, 8, false);
        }
        self.set_function(8, 7, false);
        self.set_function(8, 8, false);
        self.set_function(7, 8, false);
        for i in 0..7 {
            self.set_function(n - 1 - i, 8, false);
        }
        for i in 0..8 {
            self.set_function(8, n - 8 + i, false);
        }
    }

    fn draw_format(&mut self, mask: u8) {
        let n = self.size;
        let bits = format_bits(0b01, mask); // EC level L
        for i in 0..6 {
            self.set_function(8, i, get_bit(bits, i as u8));
            self.set_function(5 - i, 8, get_bit(bits, 9 + i as u8));
        }
        self.set_function(8, 7, get_bit(bits, 6));
        self.set_function(8, 8, get_bit(bits, 7));
        self.set_function(7, 8, get_bit(bits, 8));
        for i in 0..7 {
            self.set_function(n - 1 - i, 8, get_bit(bits, i as u8));
        }
        for i in 0..8 {
            self.set_function(8, n - 8 + i, get_bit(bits, 7 + i as u8));
        }
    }

    /// Zigzag data placement (Nayuki-style scan). Returns remainder slots.
    fn draw_codewords(&mut self, data: &[u8]) {
        let n = self.size;
        let total_bits = data.len() * 8;
        let mut i = 0usize;
        let mut right: isize = n as isize - 1;
        while right >= 1 {
            if right == 6 {
                right = 5;
            }
            let upward = ((right + 1) & 2) == 0;
            for vert in 0..n {
                for j in 0..2 {
                    let x = (right - j) as usize;
                    let y = if upward { n - 1 - vert } else { vert };
                    if !self.function[y][x] {
                        if i < total_bits {
                            let b = data[i >> 3];
                            self.modules[y][x] = (b >> (7 - (i & 7))) & 1 == 1;
                            i += 1;
                        } else {
                            // Remainder bit: fixed light, never masked.
                            self.function[y][x] = true;
                            self.modules[y][x] = false;
                        }
                    }
                }
            }
            right -= 2;
        }
        debug_assert_eq!(i, total_bits);
    }

    fn apply_mask(&mut self, mask: u8) {
        for y in 0..self.size {
            for x in 0..self.size {
                if !self.function[y][x] && mask_condition(mask, y, x) {
                    self.modules[y][x] = !self.modules[y][x];
                }
            }
        }
    }
}

// --- Penalty rules (standard N1-N4) ---

fn penalty(modules: &[Vec<bool>]) -> u32 {
    let n = modules.len();
    let mut score = 0u32;
    // N1: runs of 5+ in rows and columns.
    for y in 0..n {
        let mut run = 1;
        for x in 1..n {
            if modules[y][x] == modules[y][x - 1] {
                run += 1;
            } else {
                if run >= 5 {
                    score += 3 + (run - 5) as u32;
                }
                run = 1;
            }
        }
        if run >= 5 {
            score += 3 + (run - 5) as u32;
        }
    }
    for x in 0..n {
        let mut run = 1;
        for y in 1..n {
            if modules[y][x] == modules[y - 1][x] {
                run += 1;
            } else {
                if run >= 5 {
                    score += 3 + (run - 5) as u32;
                }
                run = 1;
            }
        }
        if run >= 5 {
            score += 3 + (run - 5) as u32;
        }
    }
    // N2: 2x2 blocks.
    for y in 0..n - 1 {
        for x in 0..n - 1 {
            let v = modules[y][x];
            if modules[y][x + 1] == v && modules[y + 1][x] == v && modules[y + 1][x + 1] == v {
                score += 3;
            }
        }
    }
    // N3: finder-like patterns 10111010000 / 00001011101.
    let pat1: [bool; 11] = [
        true, false, true, true, true, false, true, false, false, false, false,
    ];
    let pat2: [bool; 11] = [
        false, false, false, false, true, false, true, true, true, false, true,
    ];
    let check = |line: &[bool]| -> u32 {
        if line.len() < 11 {
            return 0;
        }
        let mut s = 0;
        for w in line.windows(11) {
            if w == pat1 || w == pat2 {
                s += 40;
            }
        }
        s
    };
    let mut col = vec![false; n];
    for y in 0..n {
        score += check(&modules[y]);
    }
    for x in 0..n {
        for y in 0..n {
            col[y] = modules[y][x];
        }
        score += check(&col);
    }
    // N4: dark ratio.
    let dark: usize = modules.iter().flatten().filter(|m| **m).count();
    let total = n * n;
    let percent = dark * 100 / total;
    let low = percent / 5 * 5;
    let high = low + 5;
    let low_pen = ((low as i32 * 2 - 100).abs() / 5 * 10) as u32;
    let high_pen = ((high as i32 * 2 - 100).abs() / 5 * 10) as u32;
    score + low_pen.min(high_pen)
}

/// Encode `text` (byte mode, ECC L) into a QR matrix.
pub fn encode(text: &[u8]) -> Result<QrMatrix, QrError> {
    let version = pick_version(text.len())?;
    let size = 21 + 4 * (version as usize - 1);
    let data = build_data_codewords(text, version);
    let (exp, log) = gf_tables();
    let ecc = rs_ecc(&data, ECC_CODEWORDS[version as usize], &exp, &log);
    let mut codewords = data;
    codewords.extend_from_slice(&ecc);

    // Base canvas: function patterns + unmasked data.
    let mut base = Canvas::new(size);
    base.draw_function_patterns(version);
    base.draw_codewords(&codewords);

    // Try every mask; keep the lowest penalty.
    let mut best: Option<(u32, Vec<Vec<bool>>)> = None;
    for mask in 0..8u8 {
        let mut trial = Canvas {
            size,
            modules: base.modules.clone(),
            function: base.function.clone(),
        };
        trial.apply_mask(mask);
        trial.draw_format(mask);
        let score = penalty(&trial.modules);
        if best.as_ref().map(|(s, _)| score < *s).unwrap_or(true) {
            best = Some((score, trial.modules));
        }
    }
    let (_, modules) = best.expect("at least one mask");
    Ok(QrMatrix {
        version,
        size,
        modules,
    })
}

/// Render a matrix as SVG (quiet zone 4, `scale` px per module).
pub fn to_svg(qr: &QrMatrix, scale: u32) -> String {
    let scale = scale.clamp(1, 20);
    let quiet = 4u32;
    let dim = qr.size as u32 + 2 * quiet;
    let mut s = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" version=\"1.1\" viewBox=\"0 0 {d} {d}\" shape-rendering=\"crispEdges\"><rect width=\"{d}\" height=\"{d}\" fill=\"#ffffff\"/><path d=\"",
        d = dim * scale
    );
    for (y, row) in qr.modules.iter().enumerate() {
        for (x, &m) in row.iter().enumerate() {
            if m {
                let (px, py) = ((x as u32 + quiet) * scale, (y as u32 + quiet) * scale);
                s.push_str(&format!("M{px},{py}h{scale}v{scale}h-{scale}Z"));
            }
        }
    }
    s.push_str("\" fill=\"#000000\"/></svg>");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf_tables_consistent() {
        let (exp, log) = gf_tables();
        assert_eq!(exp[0], 1);
        assert_eq!(log[1], 0);
        for i in 0..255 {
            assert_eq!(log[exp[i] as usize] as usize, i, "exp/log mismatch at {i}");
        }
        for x in 1..=255u8 {
            assert_eq!(exp[log[x as usize] as usize], x);
        }
        // 0x11D reduction spot-check: 2^8 = 0x11D ^ 0x100 = 0x1D.
        assert_eq!(exp[8], 0x1D);
    }

    #[test]
    fn rs_syndromes_zero_after_encode() {
        let (exp, log) = gf_tables();
        for (v, len) in [(1u8, 10usize), (2, 30), (3, 34), (4, 70), (5, 100)] {
            let data = build_data_codewords(&vec![0xABu8; len], v);
            let ecc = rs_ecc(&data, ECC_CODEWORDS[v as usize], &exp, &log);
            let mut full = data;
            full.extend_from_slice(&ecc);
            let syn = rs_syndromes(&full, ECC_CODEWORDS[v as usize], &exp, &log);
            assert!(syn.iter().all(|&s| s == 0), "v{v} syndromes nonzero");
            // Tampering must break the codeword.
            full[3] ^= 0xFF;
            let syn2 = rs_syndromes(&full, ECC_CODEWORDS[v as usize], &exp, &log);
            assert!(syn2.iter().any(|&s| s != 0), "v{v} tamper undetected");
        }
    }

    #[test]
    fn format_codeword_matches_canonical_vector() {
        // Thonky tutorial canonical example: ECC L, mask 0 -> 111011111000100.
        assert_eq!(format_bits(0b01, 0), 0b111011111000100);
        // Every mask's codeword must be divisible by the BCH generator 0x537:
        // clearing bits 14..10 with the generator must leave zero up there.
        for mask in 0..8u8 {
            let mut code = format_bits(0b01, mask) ^ 0x5412;
            for i in (0..5).rev() {
                if (code >> (i + 10)) & 1 == 1 {
                    code ^= 0x537 << i;
                }
            }
            assert_eq!(code & 0x7C00, 0, "BCH remainder nonzero for mask {mask}");
        }
    }

    #[test]
    fn version_capacity_boundaries() {
        assert_eq!(pick_version(0).unwrap(), 1);
        assert_eq!(pick_version(17).unwrap(), 1); // 12+136=148 <= 152
        assert_eq!(pick_version(18).unwrap(), 2);
        assert_eq!(pick_version(32).unwrap(), 2); // 12+256=268 <= 272
        assert_eq!(pick_version(33).unwrap(), 3);
        // A 34-char Dogecoin address lands on version 3 (29x29).
        assert_eq!(pick_version(34).unwrap(), 3);
        assert_eq!(pick_version(55 - 2).unwrap(), 3);
        assert!(pick_version(200).is_err());
    }

    /// Remainder bits per version (V1 has none; V2-V5 have 7).
    fn remainder_bits(version: u8) -> usize {
        match version {
            1 => 0,
            _ => 7,
        }
    }

    fn decode_data_layer(qr: &QrMatrix) -> (Vec<u8>, usize) {
        // Independent-ish reader: rebuild the function map, find the mask by
        // decoding copy-1 format info, then unmask + zigzag-read codewords.
        let n = qr.size;
        let mut function = vec![vec![false; n]; n];
        let mut mark = |r: usize, c: usize| function[r][c] = true;
        for (top, left) in [(0, 0), (0, n - 7), (n - 7, 0)] {
            for dy in 0..7 {
                for dx in 0..7 {
                    mark(top + dy, left + dx);
                }
            }
            for i in 0..8 {
                if top + 7 < n && left + i < n {
                    mark(top + 7, left + i);
                }
                if top + i < n && left + 7 < n {
                    mark(top + i, left + 7);
                }
            }
        }
        for i in 0..8 {
            mark(i, n - 8);
            mark(n - 8, i);
        }
        // Format-info areas are function modules too (both copies).
        for i in 0..6 {
            mark(8, i);
            mark(5 - i, 8);
        }
        mark(8, 7);
        mark(8, 8);
        mark(7, 8);
        for i in 0..7 {
            mark(n - 1 - i, 8);
        }
        for i in 0..8 {
            mark(8, n - 8 + i);
        }
        for i in 8..n - 8 {
            mark(6, i);
            mark(i, 6);
        }
        let pos: usize = match qr.version {
            1 => 0,
            2 => 18,
            3 => 22,
            4 => 26,
            _ => 30,
        };
        if pos != 0 {
            for dy in 0..5 {
                for dx in 0..5 {
                    mark(pos - 2 + dy, pos - 2 + dx);
                }
            }
        }
        mark(4 * qr.version as usize + 9, 8);
        // Format copy 1 bits (LSB-first per encoder placement).
        let mut raw = 0u16;
        for i in 0..6 {
            raw |= (qr.get(8, i) as u16) << i;
            raw |= (qr.get(5 - i, 8) as u16) << (9 + i);
        }
        raw |= (qr.get(8, 7) as u16) << 6;
        raw |= (qr.get(8, 8) as u16) << 7;
        raw |= (qr.get(7, 8) as u16) << 8;
        // Find mask by re-encoding candidates.
        let mut mask = None;
        for m in 0..8u8 {
            if format_bits(0b01, m) == raw {
                mask = Some(m);
                break;
            }
        }
        let mask = mask.expect("format info must decode");
        // Zigzag read with unmask.
        let mut bits = Vec::new();
        let mut right: isize = n as isize - 1;
        while right >= 1 {
            if right == 6 {
                right = 5;
            }
            let upward = ((right + 1) & 2) == 0;
            for vert in 0..n {
                for j in 0..2 {
                    let x = (right - j) as usize;
                    let y = if upward { n - 1 - vert } else { vert };
                    if !function[y][x] {
                        let mut v = qr.get(y, x);
                        if mask_condition(mask, y, x) {
                            v = !v;
                        }
                        bits.push(v);
                    }
                }
            }
            right -= 2;
        }
        // The non-function module count must equal data + remainder exactly;
        // a wrong function map (e.g. missing separators) shows up here.
        let total = (DATA_CODEWORDS[qr.version as usize] + ECC_CODEWORDS[qr.version as usize]) * 8;
        let raw_len = bits.len();
        bits.truncate(total);
        let out: Vec<u8> = bits
            .chunks(8)
            .map(|c| c.iter().fold(0u8, |a, &b| (a << 1) | b as u8))
            .collect();
        (out, raw_len)
    }

    fn roundtrip(text: &str) {
        let qr = encode(text.as_bytes()).unwrap();
        let (codewords, raw_len) = decode_data_layer(&qr);
        let dc = DATA_CODEWORDS[qr.version as usize];
        assert_eq!(
            raw_len,
            codewords.len() * 8 + remainder_bits(qr.version),
            "non-function module count wrong for {text:?} (v{})",
            qr.version
        );
        let ecc_len = ECC_CODEWORDS[qr.version as usize];
        assert_eq!(codewords.len(), dc + ecc_len);
        // ECC valid.
        let (exp, log) = gf_tables();
        let syn = rs_syndromes(&codewords, ecc_len, &exp, &log);
        assert!(syn.iter().all(|&s| s == 0), "syndromes for {text:?}");
        // Payload parses: mode 0100, 8-bit count, bytes.
        let data = &codewords[..dc];
        let bits: Vec<bool> = data
            .iter()
            .flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1 == 1))
            .collect();
        let mode = bits[0..4].iter().fold(0u8, |a, &b| (a << 1) | b as u8);
        assert_eq!(mode, 0b0100);
        let count = bits[4..12]
            .iter()
            .fold(0usize, |a, &b| (a << 1) | b as usize);
        assert_eq!(count, text.len());
        let payload: Vec<u8> = bits[12..12 + 8 * count]
            .chunks(8)
            .map(|c| c.iter().fold(0u8, |a, &b| (a << 1) | b as u8))
            .collect();
        assert_eq!(payload, text.as_bytes());
    }

    #[test]
    fn qr_roundtrips() {
        roundtrip("ntest");
        roundtrip("mfWxJ45yp6ikWQ7AQTnXc5XkrHmLr6Qy6e"); // 34-char testnet shape
        roundtrip("D8r8y7w2m3n4b5v6c7x8z9a0s1d2f3g4h5j6"); // 34-char mainnet shape
        roundtrip(&"A".repeat(100));
    }

    #[test]
    fn qr_structure_spot_checks() {
        let qr = encode(b"mfWxJ45yp6ikWQ7AQTnXc5XkrHmLr6Qy6e").unwrap();
        assert_eq!((qr.version, qr.size), (3, 29));
        // Finder corners dark, finder centers dark, separators light.
        assert!(qr.get(0, 0) && qr.get(0, 6) && qr.get(6, 0));
        assert!(qr.get(3, 3));
        assert!(!qr.get(7, 0) && !qr.get(0, 7));
        assert!(qr.get(0, 28) && qr.get(28, 0));
        // Outer separators: left of top-right finder, above bottom-left.
        assert!(!qr.get(3, 21) && !qr.get(21, 3));
        // Inner separators under top-right / right of bottom-left.
        assert!(!qr.get(7, 25) && !qr.get(25, 7));
        // Timing alternation.
        assert!(qr.get(6, 8) && !qr.get(6, 9) && qr.get(8, 6) && !qr.get(9, 6));
        // Dark module V3: row 21, col 8.
        assert!(qr.get(21, 8));
        // Alignment center V3 at (22,22).
        assert!(qr.get(22, 22));
        // SVG sanity: V3 is 29 modules + 8 quiet = 37, at scale 4 -> 148px.
        let svg = to_svg(&qr, 4);
        assert!(svg.starts_with("<svg") && svg.contains("0 0 148 148") && svg.ends_with("</svg>"));
    }
}
