//! Minimal QR Code encoder (byte mode, ECC levels L/M, versions 1–5).
//!
//! Purpose: render a scannable QR for a wallet address (or `dogecoin:`
//! payment URI) on the Receive page without third-party services (which
//! would leak the address). Only what that needs is implemented:
//!
//! - Byte mode, error-correction level M by default (~15% recovery; L
//!   kept for compatibility), auto version 1–5 with block interleaving
//!   where the level needs multiple blocks (M on V4–V5).
//! - A raw Dogecoin address (~34 chars) lands on version 3 (29×29); a
//!   `dogecoin:` URI lands on V4, a URI with amount on V4–V5.
//! - Mask auto-select over all 8 patterns with the standard penalty rules.
//!
//! Layout facts implemented (ISO 18004 / Thonky tutorial): finder,
//! separator, and timing patterns, alignment patterns for V2–V5, format
//! info as BCH(15,5) masked with 0x5412 in both copies, zigzag data
//! placement skipping column 6, unmasked zero remainder bits, dark module
//! at (4V+9, 8). Correctness is proven by round-trip tests against the
//! independent `rxing` decoder (see `tests/qr_roundtrip.rs`), not just by
//! the self-consistency checks in this module.

use std::fmt;

/// QR matrix: `size × size` booleans, `true` = dark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMatrix {
    pub version: u8,
    pub level: EcLevel,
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
    BadAddress(String),
    BadAmount(String),
}

impl fmt::Display for QrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TextTooLong { len, max } => {
                write!(f, "text too long for QR versions 1-5: {len} > {max} bytes")
            }
            Self::BadAddress(detail) => write!(f, "invalid Dogecoin address: {detail}"),
            Self::BadAmount(detail) => write!(f, "invalid amount: {detail}"),
        }
    }
}

impl std::error::Error for QrError {}

/// Error-correction level. M (~15% recovery) is the default: it survives
/// the smudges and screen glare of real-world scanning far better than L.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EcLevel {
    /// ~7% recovery. Single data block on every supported version.
    L,
    /// ~15% recovery (default). Versions 4–5 use 2 interleaved blocks.
    #[default]
    M,
}

impl EcLevel {
    /// Format-info EC bits (ISO 18004 Table 25).
    fn format_bits(self) -> u8 {
        match self {
            Self::L => 0b01,
            Self::M => 0b00,
        }
    }

    fn data_codewords(self, version: u8) -> usize {
        match self {
            Self::L => DATA_CODEWORDS_L[version as usize],
            Self::M => DATA_CODEWORDS_M[version as usize],
        }
    }

    fn ecc_per_block(self, version: u8) -> usize {
        match self {
            Self::L => ECC_CODEWORDS_L[version as usize],
            Self::M => ECC_CODEWORDS_M[version as usize],
        }
    }

    fn blocks(self, version: u8) -> usize {
        match self {
            Self::L => 1,
            Self::M => BLOCKS_M[version as usize],
        }
    }

    /// Largest byte-mode payload (bytes) across versions 1–5.
    pub fn max_bytes(self) -> usize {
        (self.data_codewords(5) * 8 - 12) / 8
    }
}

// Version tables (index = version): data codewords, ECC codewords per block.
// L: single block throughout. M: V4/V5 split into 2 even blocks.
const DATA_CODEWORDS_L: [usize; 6] = [0, 19, 34, 55, 80, 108];
const ECC_CODEWORDS_L: [usize; 6] = [0, 7, 10, 15, 20, 26];
const DATA_CODEWORDS_M: [usize; 6] = [0, 16, 28, 44, 64, 86];
const ECC_CODEWORDS_M: [usize; 6] = [0, 10, 16, 26, 18, 24];
const BLOCKS_M: [usize; 6] = [0, 1, 1, 1, 2, 2];

// --- GF(256) with 0x11D (x^8+x^4+x^3+x^2+1), generator 2 ---

fn gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    for (i, slot) in exp.iter_mut().enumerate().take(255) {
        *slot = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11D;
        }
    }
    // Period-255 wraparound: slots 255..512 mirror slots 0..255 (the
    // sequential original read freshly-written slots 255..256, which equal
    // slots 0..1 — the modulo below reproduces exactly that).
    let (head, tail) = exp.split_at_mut(255);
    for (j, slot) in tail.iter_mut().enumerate() {
        *slot = head[j % 255];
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

fn pick_version(len: usize, level: EcLevel) -> Result<u8, QrError> {
    let max = level.max_bytes();
    if len > max {
        return Err(QrError::TextTooLong { len, max });
    }
    for v in 1u8..=5u8 {
        let capacity_bits = level.data_codewords(v) * 8;
        if 4 + 8 + 8 * len <= capacity_bits {
            return Ok(v);
        }
    }
    Err(QrError::TextTooLong { len, max })
}

fn build_data_codewords(text: &[u8], capacity: usize) -> Vec<u8> {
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
    bits.extend(std::iter::repeat_n(
        false,
        4.min(cap_bits.saturating_sub(bits.len())),
    ));
    while !bits.len().is_multiple_of(8) {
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

    fn draw_format(&mut self, mask: u8, level: EcLevel) {
        let n = self.size;
        let bits = format_bits(level.format_bits(), mask);
        // Both copies place the 15-bit string MSB-first in reading order:
        // copy 1 reads (8,0..5),(8,7),(8,8),(7,8),(5..0,8); copy 2 reads
        // (n-1..n-7,8) bottom-to-top, then (8,n-8..n-1) left-to-right.
        for i in 0..6 {
            self.set_function(8, i, get_bit(bits, 14 - i as u8));
            self.set_function(5 - i, 8, get_bit(bits, 5 - i as u8));
        }
        self.set_function(8, 7, get_bit(bits, 8));
        self.set_function(8, 8, get_bit(bits, 7));
        self.set_function(7, 8, get_bit(bits, 6));
        for i in 0..7 {
            self.set_function(n - 1 - i, 8, get_bit(bits, 14 - i as u8));
        }
        for i in 0..8 {
            self.set_function(8, n - 8 + i, get_bit(bits, 7 - i as u8));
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
    for row in modules {
        let mut run = 1;
        for x in 1..n {
            if row[x] == row[x - 1] {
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
    for row in modules {
        score += check(row);
    }
    for x in 0..n {
        for (slot, row) in col.iter_mut().zip(modules.iter()) {
            *slot = row[x];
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

/// Split data codewords into blocks, compute per-block ECC, and interleave
/// (data round-robin, then ECC round-robin) into the final sequence.
fn interleave_blocks(
    data: &[u8],
    blocks: usize,
    ecc_per_block: usize,
    exp: &[u8; 512],
    log: &[u8; 256],
) -> Vec<u8> {
    assert!(blocks >= 1 && data.len().is_multiple_of(blocks));
    let block_len = data.len() / blocks;
    let mut ecc_blocks = Vec::with_capacity(blocks);
    for b in 0..blocks {
        ecc_blocks.push(rs_ecc(
            &data[b * block_len..(b + 1) * block_len],
            ecc_per_block,
            exp,
            log,
        ));
    }
    let mut out = Vec::with_capacity(data.len() + blocks * ecc_per_block);
    for i in 0..block_len {
        for b in 0..blocks {
            out.push(data[b * block_len + i]);
        }
    }
    for i in 0..ecc_per_block {
        for block in &ecc_blocks {
            out.push(block[i]);
        }
    }
    out
}

/// Encode `text` (byte mode, ECC [`EcLevel::M`]) into a QR matrix.
pub fn encode(text: &[u8]) -> Result<QrMatrix, QrError> {
    encode_with_level(text, EcLevel::default())
}

/// Encode `text` (byte mode) at an explicit EC level into a QR matrix.
pub fn encode_with_level(text: &[u8], level: EcLevel) -> Result<QrMatrix, QrError> {
    let version = pick_version(text.len(), level)?;
    let size = 21 + 4 * (version as usize - 1);
    let data = build_data_codewords(text, level.data_codewords(version));
    let (exp, log) = gf_tables();
    let codewords = interleave_blocks(
        &data,
        level.blocks(version),
        level.ecc_per_block(version),
        &exp,
        &log,
    );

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
        trial.draw_format(mask, level);
        let score = penalty(&trial.modules);
        if best.as_ref().map(|(s, _)| score < *s).unwrap_or(true) {
            best = Some((score, trial.modules));
        }
    }
    let (_, modules) = best.expect("at least one mask");
    Ok(QrMatrix {
        version,
        level,
        size,
        modules,
    })
}

/// Quiet-zone width in modules (ISO minimum, all four sides).
pub const QUIET_MODULES: u32 = 4;

/// Smallest integer scale giving at least ~512 px across (quiet zone
/// included), so every module stays an exact number of pixels.
pub fn auto_scale(qr: &QrMatrix) -> u32 {
    let dim = qr.size as u32 + 2 * QUIET_MODULES;
    512u32.div_ceil(dim).clamp(1, 20)
}

/// Total modules across one side, quiet zone included.
pub fn total_modules(qr: &QrMatrix) -> u32 {
    qr.size as u32 + 2 * QUIET_MODULES
}

/// Render a matrix as SVG (quiet zone 4, `scale` px per module). Pure
/// `#ffffff` background, pure `#000000` modules, no antialiasing hints
/// beyond `crispEdges`, no decoration. `width`/`height` carry the exact
/// pixel size so browsers never have to guess an aspect ratio.
pub fn to_svg(qr: &QrMatrix, scale: u32) -> String {
    let scale = scale.clamp(1, 20);
    let dim = total_modules(qr);
    let mut s = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" version=\"1.1\" width=\"{d}\" height=\"{d}\" viewBox=\"0 0 {d} {d}\" shape-rendering=\"crispEdges\"><rect width=\"{d}\" height=\"{d}\" fill=\"#ffffff\"/><path d=\"",
        d = dim * scale
    );
    for (y, row) in qr.modules.iter().enumerate() {
        for (x, &m) in row.iter().enumerate() {
            if m {
                let (px, py) = (
                    (x as u32 + QUIET_MODULES) * scale,
                    (y as u32 + QUIET_MODULES) * scale,
                );
                s.push_str(&format!("M{px},{py}h{scale}v{scale}h-{scale}Z"));
            }
        }
    }
    s.push_str("\" fill=\"#000000\"/></svg>");
    s
}

/// Render a matrix to 8-bit grayscale pixels (0 = black, 255 = white),
/// quiet zone included. Returns `(pixels, width)`; the image is square.
pub fn render_pixels(qr: &QrMatrix, scale: u32) -> (Vec<u8>, u32) {
    let scale = scale.clamp(1, 20).max(1);
    let dim = total_modules(qr);
    let px = dim * scale;
    let mut buf = vec![255u8; (px * px) as usize];
    for (y, row) in qr.modules.iter().enumerate() {
        for (x, &m) in row.iter().enumerate() {
            if m {
                for dy in 0..scale {
                    for dx in 0..scale {
                        let px_ = (x as u32 + QUIET_MODULES) * scale + dx;
                        let py_ = (y as u32 + QUIET_MODULES) * scale + dy;
                        buf[(py_ * px + px_) as usize] = 0;
                    }
                }
            }
        }
    }
    (buf, px)
}

/// Render a matrix as lossless PNG bytes (8-bit grayscale, quiet zone 4).
pub fn to_png(qr: &QrMatrix, scale: u32) -> Result<Vec<u8>, String> {
    let (pixels, dim) = render_pixels(qr, scale);
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, dim, dim);
    encoder.set_color(png::ColorType::Grayscale);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder
        .write_header()
        .map_err(|e| format!("png header: {e}"))?;
    writer
        .write_image_data(&pixels)
        .map_err(|e| format!("png data: {e}"))?;
    drop(writer);
    Ok(out)
}

// --- Dogecoin payloads -----------------------------------------------------

/// Builds a validated payment payload: either the raw address or a
/// `dogecoin:<address>[?amount=<doge>]` URI. Rejects anything that is not
/// exactly that (whitespace, quotes, line breaks, bad checksum, bad amount)
/// so a QR never encodes a near-miss the user can't see.
pub fn payment_payload(
    address: &str,
    uri_format: bool,
    amount_doge: Option<&str>,
) -> Result<String, QrError> {
    validate_address(address)?;
    match (uri_format, amount_doge) {
        (false, None) => Ok(address.to_string()),
        (false, Some(_)) => Err(QrError::BadAmount(
            "amount needs the payment-URI format".to_string(),
        )),
        (true, None) => Ok(format!("dogecoin:{address}")),
        (true, Some(amount)) => {
            let koinu = parse_amount_doge(amount)?;
            Ok(format!(
                "dogecoin:{address}?amount={}",
                format_amount_doge(koinu)
            ))
        }
    }
}

/// Validates a P2PKH address for QR encoding: strict base58, 25 decoded
/// bytes, valid checksum, and a known Dogecoin version byte.
pub fn validate_address(addr: &str) -> Result<(), QrError> {
    if addr.is_empty() {
        return Err(QrError::BadAddress("empty".to_string()));
    }
    if addr
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(QrError::BadAddress(
            "whitespace or control characters are not allowed".to_string(),
        ));
    }
    let (version, _) = crate::wallet::address::decode_address(addr)
        .map_err(|e| QrError::BadAddress(e.to_string()))?;
    for network in [
        crate::config::Network::Mainnet,
        crate::config::Network::Testnet,
        crate::config::Network::Regtest,
    ] {
        if version == network.p2pkh_prefix() {
            return Ok(());
        }
    }
    Err(QrError::BadAddress(format!(
        "unknown version byte 0x{version:02x} (want P2PKH)"
    )))
}

/// Parses a DOGE decimal amount to integer koinu. Accepts `10`, `10.5`,
/// `0.00000001`; rejects signs, exponents, >8 decimals, zero, overflow.
fn parse_amount_doge(amount: &str) -> Result<i64, QrError> {
    if amount.is_empty() {
        return Err(QrError::BadAmount("empty".to_string()));
    }
    let (whole, frac) = match amount.split_once('.') {
        Some((w, f)) => (w, f),
        None => (amount, ""),
    };
    if whole.is_empty() || frac.len() > 8 {
        return Err(QrError::BadAmount(format!("bad shape: {amount:?}")));
    }
    if !whole.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return Err(QrError::BadAmount(format!("digits only: {amount:?}")));
    }
    let mut frac_padded = frac.to_string();
    while frac_padded.len() < 8 {
        frac_padded.push('0');
    }
    let whole_koinu: i64 = whole
        .parse::<i64>()
        .map_err(|_| QrError::BadAmount(format!("out of range: {amount:?}")))?
        .checked_mul(100_000_000)
        .ok_or_else(|| QrError::BadAmount(format!("out of range: {amount:?}")))?;
    let frac_koinu: i64 = if frac_padded.is_empty() {
        0
    } else {
        frac_padded
            .parse::<i64>()
            .map_err(|_| QrError::BadAmount(format!("out of range: {amount:?}")))?
    };
    let total = whole_koinu
        .checked_add(frac_koinu)
        .ok_or_else(|| QrError::BadAmount(format!("out of range: {amount:?}")))?;
    if total <= 0 {
        return Err(QrError::BadAmount("must be greater than zero".to_string()));
    }
    Ok(total)
}

/// Canonical DOGE rendering of integer koinu (trims trailing zeros: `10`,
/// `0.5`, never `10.00000000`).
fn format_amount_doge(koinu: i64) -> String {
    let whole = koinu / 100_000_000;
    let frac = (koinu % 100_000_000) as u32;
    if frac == 0 {
        return whole.to_string();
    }
    let mut digits = format!("{frac:08}");
    while digits.ends_with('0') {
        digits.pop();
    }
    format!("{whole}.{digits}")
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
        // (level, version, payload len); multi-block cases deinterleave first.
        for (level, v, len) in [
            (EcLevel::L, 1u8, 10usize),
            (EcLevel::L, 3, 34),
            (EcLevel::L, 5, 100),
            (EcLevel::M, 1, 10),
            (EcLevel::M, 3, 34),
            (EcLevel::M, 4, 50),
            (EcLevel::M, 5, 80),
        ] {
            let data = build_data_codewords(&vec![0xABu8; len], level.data_codewords(v));
            let full =
                interleave_blocks(&data, level.blocks(v), level.ecc_per_block(v), &exp, &log);
            // Deinterleave into blocks and check each block's syndromes.
            let blocks = level.blocks(v);
            let data_len = level.data_codewords(v);
            let ecc_len = level.ecc_per_block(v);
            let block_len = data_len / blocks;
            for b in 0..blocks {
                let mut block = Vec::with_capacity(block_len + ecc_len);
                for i in 0..block_len {
                    block.push(full[i * blocks + b]);
                }
                for i in 0..ecc_len {
                    block.push(full[data_len + i * blocks + b]);
                }
                let syn = rs_syndromes(&block, ecc_len, &exp, &log);
                assert!(
                    syn.iter().all(|&s| s == 0),
                    "{level:?} v{v} block {b} syndromes nonzero"
                );
            }
            // Tampering must break the codeword.
            let mut tampered = full.clone();
            tampered[3] ^= 0xFF;
            let b = 3 % blocks;
            let mut block = Vec::with_capacity(block_len + ecc_len);
            for i in 0..block_len {
                block.push(tampered[i * blocks + b]);
            }
            for i in 0..ecc_len {
                block.push(tampered[data_len + i * blocks + b]);
            }
            let syn2 = rs_syndromes(&block, ecc_len, &exp, &log);
            assert!(
                syn2.iter().any(|&s| s != 0),
                "{level:?} v{v} tamper undetected"
            );
        }
    }

    #[test]
    fn format_codeword_matches_canonical_vector() {
        // Thonky tutorial canonical example: ECC L, mask 0 -> 111011111000100.
        assert_eq!(format_bits(0b01, 0), 0b111011111000100);
        // Every mask's codeword must be divisible by the BCH generator 0x537:
        // clearing bits 14..10 with the generator must leave zero up there.
        for level in [EcLevel::L, EcLevel::M] {
            for mask in 0..8u8 {
                let mut code = format_bits(level.format_bits(), mask) ^ 0x5412;
                for i in (0..5).rev() {
                    if (code >> (i + 10)) & 1 == 1 {
                        code ^= 0x537 << i;
                    }
                }
                assert_eq!(
                    code & 0x7C00,
                    0,
                    "BCH remainder nonzero for {level:?} mask {mask}"
                );
            }
        }
    }

    #[test]
    fn version_capacity_boundaries() {
        // Level L (legacy): V1..V5 byte caps 17/32/53/78/106.
        assert_eq!(pick_version(0, EcLevel::L).unwrap(), 1);
        assert_eq!(pick_version(17, EcLevel::L).unwrap(), 1); // 12+136=148 <= 152
        assert_eq!(pick_version(18, EcLevel::L).unwrap(), 2);
        assert_eq!(pick_version(32, EcLevel::L).unwrap(), 2); // 12+256=268 <= 272
        assert_eq!(pick_version(33, EcLevel::L).unwrap(), 3);
        assert_eq!(pick_version(34, EcLevel::L).unwrap(), 3);
        assert_eq!(pick_version(55 - 2, EcLevel::L).unwrap(), 3);
        assert_eq!(EcLevel::L.max_bytes(), 106);
        assert!(pick_version(200, EcLevel::L).is_err());
        // Level M (default): V1..V5 byte caps 14/26/42/62/84.
        assert_eq!(pick_version(0, EcLevel::M).unwrap(), 1);
        assert_eq!(pick_version(14, EcLevel::M).unwrap(), 1); // 12+112=124 <= 128
        assert_eq!(pick_version(15, EcLevel::M).unwrap(), 2);
        assert_eq!(pick_version(26, EcLevel::M).unwrap(), 2); // 12+208=220 <= 224
        assert_eq!(pick_version(27, EcLevel::M).unwrap(), 3);
        // A 34-char Dogecoin address lands on version 3 (29x29).
        assert_eq!(pick_version(34, EcLevel::M).unwrap(), 3);
        assert_eq!(pick_version(42, EcLevel::M).unwrap(), 3); // 12+336=348 <= 352
        assert_eq!(pick_version(43, EcLevel::M).unwrap(), 4);
        assert_eq!(pick_version(62, EcLevel::M).unwrap(), 4);
        assert_eq!(pick_version(63, EcLevel::M).unwrap(), 5);
        assert_eq!(EcLevel::M.max_bytes(), 84);
        assert!(pick_version(200, EcLevel::M).is_err());
        assert!(pick_version(85, EcLevel::M).is_err());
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
        // Format copy 1 bits (MSB-first in reading order, per ISO 18004).
        let mut raw = 0u16;
        for i in 0..6 {
            raw |= (qr.get(8, i) as u16) << (14 - i);
            raw |= (qr.get(5 - i, 8) as u16) << (5 - i);
        }
        raw |= (qr.get(8, 7) as u16) << 8;
        raw |= (qr.get(8, 8) as u16) << 7;
        raw |= (qr.get(7, 8) as u16) << 6;
        // Find mask by re-encoding candidates.
        let mut mask = None;
        for m in 0..8u8 {
            if format_bits(qr.level.format_bits(), m) == raw {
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
        let total = (qr.level.data_codewords(qr.version)
            + qr.level.ecc_per_block(qr.version) * qr.level.blocks(qr.version))
            * 8;
        let raw_len = bits.len();
        bits.truncate(total);
        let out: Vec<u8> = bits
            .chunks(8)
            .map(|c| c.iter().fold(0u8, |a, &b| (a << 1) | b as u8))
            .collect();
        (out, raw_len)
    }

    fn roundtrip(text: &str, level: EcLevel) {
        let qr = encode_with_level(text.as_bytes(), level).unwrap();
        let (codewords, raw_len) = decode_data_layer(&qr);
        let dc = level.data_codewords(qr.version);
        assert_eq!(
            raw_len,
            codewords.len() * 8 + remainder_bits(qr.version),
            "non-function module count wrong for {text:?} (v{})",
            qr.version
        );
        let blocks = level.blocks(qr.version);
        let ecc_len = level.ecc_per_block(qr.version);
        assert_eq!(codewords.len(), dc + ecc_len * blocks);
        // ECC valid per block (deinterleave first).
        let (exp, log) = gf_tables();
        let block_len = dc / blocks;
        for b in 0..blocks {
            let mut block = Vec::with_capacity(block_len + ecc_len);
            for i in 0..block_len {
                block.push(codewords[i * blocks + b]);
            }
            for i in 0..ecc_len {
                block.push(codewords[dc + i * blocks + b]);
            }
            let syn = rs_syndromes(&block, ecc_len, &exp, &log);
            assert!(
                syn.iter().all(|&s| s == 0),
                "syndromes for {text:?} block {b}"
            );
        }
        // Payload parses: mode 0100, 8-bit count, bytes.
        // Deinterleave the data section back to block-major first.
        let mut data = vec![0u8; dc];
        for i in 0..block_len {
            for b in 0..blocks {
                data[b * block_len + i] = codewords[i * blocks + b];
            }
        }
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
        for level in [EcLevel::L, EcLevel::M] {
            roundtrip("ntest", level);
            roundtrip("mfWxJ45yp6ikWQ7AQTnXc5XkrHmLr6Qy6e", level); // 34-char testnet shape
            roundtrip("D8r8y7w2m3n4b5v6c7x8z9a0s1d2f3g4h5j6", level); // 34-char mainnet shape
        }
        roundtrip(&"A".repeat(100), EcLevel::L);
        roundtrip(&"A".repeat(84), EcLevel::M); // V5-M max, multi-block
        roundtrip(&"A".repeat(63), EcLevel::M); // V5-M floor, multi-block
        roundtrip(
            "dogecoin:mfWxJ45yp6ikWQ7AQTnXc5XkrHmLr6Qy6e?amount=10",
            EcLevel::M,
        );
    }

    #[test]
    fn qr_structure_spot_checks() {
        let qr = encode(b"mfWxJ45yp6ikWQ7AQTnXc5XkrHmLr6Qy6e").unwrap();
        assert_eq!(qr.level, EcLevel::M);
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
        // SVG sanity: V3 is 29 modules + 8 quiet = 37, at scale 4 -> 148px,
        // with explicit width/height and a 4-module quiet offset on dark rects.
        let svg = to_svg(&qr, 4);
        assert!(svg.starts_with("<svg") && svg.ends_with("</svg>"));
        assert!(svg.contains("width=\"148\" height=\"148\""));
        assert!(svg.contains("viewBox=\"0 0 148 148\""));
        assert!(svg.contains("fill=\"#ffffff\"") && svg.contains("fill=\"#000000\""));
        // Top-left finder corner (0,0) renders at quiet offset (16,16).
        assert!(svg.contains("M16,16h4v4h-4Z"));
        // Auto scale guarantees >= 512px with integer modules.
        let auto = auto_scale(&qr);
        assert_eq!(auto, 14);
        assert_eq!(total_modules(&qr) * auto, 518);
        let png = to_png(&qr, auto).expect("png encodes");
        assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]); // PNG magic
    }

    fn test_address() -> String {
        // Deterministic valid testnet P2PKH (checksum computed, always valid).
        crate::wallet::p2pkh_address(&[0x02u8; 33], 0x71).expect("test address")
    }

    #[test]
    fn payload_shapes() {
        let addr = test_address();
        assert_eq!(
            payment_payload(&addr, false, None).unwrap(),
            addr.to_string()
        );
        assert_eq!(
            payment_payload(&addr, true, None).unwrap(),
            format!("dogecoin:{addr}")
        );
        assert_eq!(
            payment_payload(&addr, true, Some("10")).unwrap(),
            format!("dogecoin:{addr}?amount=10")
        );
        assert_eq!(
            payment_payload(&addr, true, Some("0.50")).unwrap(),
            format!("dogecoin:{addr}?amount=0.5")
        );
        // Rejections: bad checksum, whitespace, bad amounts, amount w/o URI.
        let mut bad = addr.clone();
        bad.pop();
        bad.push(if addr.ends_with('X') { 'e' } else { 'X' });
        assert!(payment_payload(&bad, false, None).is_err());
        assert!(payment_payload(&format!(" {addr}"), false, None).is_err());
        assert!(payment_payload(&format!("{addr}\n"), false, None).is_err());
        assert!(payment_payload("", false, None).is_err());
        assert!(payment_payload(&addr, false, Some("10")).is_err());
        assert!(payment_payload(&addr, true, Some("0")).is_err());
        assert!(payment_payload(&addr, true, Some("-1")).is_err());
        assert!(payment_payload(&addr, true, Some("1.000000001")).is_err());
        assert!(payment_payload(&addr, true, Some("1e3")).is_err());
        assert!(payment_payload(&addr, true, Some("abc")).is_err());
        // Unknown version byte (0x00 P2PKH-style): decodes but is rejected.
        assert!(payment_payload("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", false, None).is_err());
    }

    #[test]
    fn amount_parsing_shapes() {
        assert_eq!(parse_amount_doge("10").unwrap(), 1_000_000_000);
        assert_eq!(parse_amount_doge("0.00000001").unwrap(), 1);
        assert_eq!(parse_amount_doge("0.50").unwrap(), 50_000_000);
        assert_eq!(format_amount_doge(1_000_000_000), "10");
        assert_eq!(format_amount_doge(50_000_000), "0.5");
        assert_eq!(format_amount_doge(1), "0.00000001");
        assert!(parse_amount_doge("").is_err());
        assert!(parse_amount_doge(".5").is_err());
        assert!(parse_amount_doge("99999999999999999999").is_err());
    }

    #[test]
    fn png_pixels_are_crisp_and_square() {
        let qr = encode(b"mfWxJ45yp6ikWQ7AQTnXc5XkrHmLr6Qy6e").unwrap();
        let scale = 6;
        let (pixels, dim) = render_pixels(&qr, scale);
        assert_eq!(dim, (qr.size as u32 + 8) * scale);
        assert_eq!(pixels.len(), (dim * dim) as usize);
        // Quiet border: 4 modules of pure white on every side.
        let border = 4 * scale as usize;
        let dim = dim as usize;
        for y in 0..dim {
            for x in 0..dim {
                let edge = x < border || y < border || x >= dim - border || y >= dim - border;
                if edge {
                    assert_eq!(pixels[y * dim + x], 255, "quiet zone dirty at {x},{y}");
                }
            }
        }
        // Every module block is uniformly one color (integer scaling, no blur).
        for (my, row) in qr.modules.iter().enumerate() {
            for (mx, &m) in row.iter().enumerate() {
                let want = if m { 0u8 } else { 255u8 };
                for dy in 0..scale as usize {
                    for dx in 0..scale as usize {
                        let x = (mx + 4) * scale as usize + dx;
                        let y = (my + 4) * scale as usize + dy;
                        assert_eq!(pixels[y * dim + x], want, "module {mx},{my} not uniform");
                    }
                }
            }
        }
    }
}
