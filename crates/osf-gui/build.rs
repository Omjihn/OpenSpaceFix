#[cfg(windows)]
fn sample_r2a_logo(px: f32, py: f32, size: f32) -> (f32, f32) {
    // Map [0, size] -> [0, 128] design space
    let scale = 128.0 / size;
    let x0 = px * scale;
    let y0 = py * scale;

    // Rounded dark badge (rx = 18 in 128-space)
    let bx = (x0 - 64.0).abs() - 46.0;
    let by = (y0 - 64.0).abs() - 46.0;
    let badge_sdf = bx.max(0.0).hypot(by.max(0.0)) + bx.max(by).min(0.0) - 18.0;
    if badge_sdf > 0.0 {
        return (0.0, 0.0); // transparent outside badge
    }

    // Scale logo slightly inward for clean padding
    let x = (x0 - 64.0) / 0.86 + 64.0;
    let y = (y0 - 64.0) / 0.86 + 64.0;

    // 3 Peer Medallions at (64, 18), (24.2, 87), (103.8, 87)
    let peers = [(64.0_f32, 18.0_f32), (24.2, 87.0), (103.8, 87.0)];
    let mut in_peer_knockout = false;
    for &(cx, cy) in &peers {
        let lx = x - cx;
        let ly = y - cy;
        let d = lx.hypot(ly);
        if d <= 15.5 {
            in_peer_knockout = true;
        }
        if d <= 12.2 {
            let in_head = lx.hypot(ly + 3.0) <= 3.6;
            let in_shoulders = ly >= 2.0
                && ly <= 10.6
                && (lx / 7.5).powi(2) + ((ly - 10.6) / 8.6).powi(2) <= 1.0;
            return (if in_head || in_shoulders { 0.0 } else { 1.0 }, 1.0);
        }
    }

    // Bold P2P Bypass Ring (r = 46, half-width = 2.8), broken cleanly at peer knockouts
    let rd = (x - 64.0).hypot(y - 64.0);
    if !in_peer_knockout && (rd - 46.0).abs() <= 2.8 {
        return (1.0, 1.0);
    }

    // Diagonal strike-through white slash line (44, 84) -> (84, 44)
    let diag_dist = ((x + y) - 128.0).abs() * std::f32::consts::FRAC_1_SQRT_2;
    let along = (x - y).abs() * std::f32::consts::FRAC_1_SQRT_2;
    if diag_dist <= 1.5 && along <= 28.5 {
        return (1.0, 1.0);
    }

    // Central 3-blade server (46..82, 44..84) with negative-space slash & blade slots
    if (46.0..=82.0).contains(&x) && (44.0..=84.0).contains(&y) {
        if diag_dist <= 3.6 {
            return (0.0, 1.0);
        }
        let in_blade = (51.0..=77.0).contains(&x)
            && ((51.0..=57.0).contains(&y)
                || (61.0..=67.0).contains(&y)
                || (71.0..=77.0).contains(&y));
        if in_blade {
            return (0.0, 1.0);
        }
        return (1.0, 1.0);
    }

    (0.0, 1.0) // dark badge background
}

#[cfg(windows)]
fn render_bgra_bottom_up(size: usize) -> Vec<u8> {
    let mut bgra = vec![0u8; size * size * 4];
    let size_f = size as f32;
    for y in 0..size {
        for x in 0..size {
            let mut fg_acc = 0.0_f32;
            let mut alpha_acc = 0.0_f32;
            for sy in 0..4 {
                for sx in 0..4 {
                    let px = x as f32 + (sx as f32 + 0.5) * 0.25;
                    let py = y as f32 + (sy as f32 + 0.5) * 0.25;
                    let (fg, a) = sample_r2a_logo(px, py, size_f);
                    fg_acc += fg;
                    alpha_acc += a;
                }
            }
            let fg_cov = fg_acc / 16.0;
            let a_cov = alpha_acc / 16.0;
            let (r, g, b, a) = if a_cov <= 0.01 {
                (0u8, 0u8, 0u8, 0u8)
            } else {
                let c = (16.0 + (245.0 - 16.0) * (fg_cov / a_cov).clamp(0.0, 1.0)).round() as u8;
                (c, c, c, (a_cov * 255.0).round() as u8)
            };
            // BMP/ICO DIB pixel order is bottom-up BGRA
            let dst_y = size - 1 - y;
            let idx = (dst_y * size + x) * 4;
            bgra[idx] = b;
            bgra[idx + 1] = g;
            bgra[idx + 2] = r;
            bgra[idx + 3] = a;
        }
    }
    bgra
}

#[cfg(windows)]
fn encode_ico(sizes: &[usize]) -> Vec<u8> {
    let mut images: Vec<(usize, Vec<u8>)> = Vec::with_capacity(sizes.len());
    for &size in sizes {
        let pixels = render_bgra_bottom_up(size);
        let and_row_bytes = size.div_ceil(32) * 4;
        let and_mask = vec![0u8; and_row_bytes * size];

        let mut entry = Vec::with_capacity(40 + pixels.len() + and_mask.len());
        // BITMAPINFOHEADER (40 bytes)
        entry.extend_from_slice(&40u32.to_le_bytes()); // biSize
        entry.extend_from_slice(&(size as i32).to_le_bytes()); // biWidth
        entry.extend_from_slice(&((size * 2) as i32).to_le_bytes()); // biHeight (XOR + AND)
        entry.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
        entry.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
        entry.extend_from_slice(&0u32.to_le_bytes()); // biCompression (BI_RGB)
        entry.extend_from_slice(&((pixels.len() + and_mask.len()) as u32).to_le_bytes()); // biSizeImage
        entry.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
        entry.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
        entry.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
        entry.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant
        entry.extend_from_slice(&pixels);
        entry.extend_from_slice(&and_mask);
        images.push((size, entry));
    }

    let mut ico = Vec::new();
    // ICONDIR header (6 bytes)
    ico.extend_from_slice(&0u16.to_le_bytes()); // idReserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // idType (1 = ICO)
    ico.extend_from_slice(&(images.len() as u16).to_le_bytes()); // idCount

    let mut offset = 6 + images.len() * 16;
    for (size, data) in &images {
        let dim = if *size >= 256 { 0u8 } else { *size as u8 };
        ico.push(dim); // bWidth
        ico.push(dim); // bHeight
        ico.push(0); // bColorCount
        ico.push(0); // bReserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // wPlanes
        ico.extend_from_slice(&32u16.to_le_bytes()); // wBitCount
        ico.extend_from_slice(&(data.len() as u32).to_le_bytes()); // dwBytesInRes
        ico.extend_from_slice(&(offset as u32).to_le_bytes()); // dwImageOffset
        offset += data.len();
    }
    for (_, data) in images {
        ico.extend_from_slice(&data);
    }
    ico
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    #[cfg(windows)]
    {
        let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
        if target_os == "windows" {
            let out_dir = std::path::PathBuf::from(
                std::env::var("OUT_DIR").expect("OUT_DIR not set"),
            );
            let ico_path = out_dir.join("openspacefix.ico");
            let ico_bytes = encode_ico(&[16, 32, 48, 64]);
            std::fs::write(&ico_path, ico_bytes).expect("failed to write openspacefix.ico");

            let mut res = winresource::WindowsResource::new();
            res.set_language(0x0409); // English (United States)
            res.set_icon(ico_path.to_str().expect("non-UTF8 icon path"));
            res.set("ProductName", "OpenSpaceFix");
            res.set(
                "FileDescription",
                "OpenSpaceFix // P2P Transport & Virtual LAN Utility",
            );
            res.set(
                "LegalCopyright",
                "OpenSpaceFix Contributors (LGPL-3.0-or-later)",
            );
            res.set("OriginalFilename", "openspacefix-gui.exe");
            res.compile()
                .expect("failed to compile Windows icon resource");
        }
    }
}
