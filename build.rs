#![forbid(unsafe_code)]

use std::env;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let out_dir = match env::var_os("OUT_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => return,
    };

    let ico_path = out_dir.join("kontur_gx.ico");
    if let Err(err) = generate_neon_hexagon_ico(&ico_path) {
        eprintln!("cargo:warning=Не удалось сгенерировать иконку kontur_gx.ico: {err}");
        return;
    }

    embed_windows_resources(&ico_path);
    copy_webview2_loader_dll(&out_dir);
}

fn copy_webview2_loader_dll(out_dir: &Path) {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => "x64",
        Ok("aarch64") => "arm64",
        Ok("x86") => "x86",
        _ => return,
    };
    let Some(build_dir) = out_dir.parent().and_then(|p| p.parent()) else {
        return;
    };
    let Some(profile_dir) = build_dir.parent() else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(build_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("webview2-com-sys-") {
            continue;
        }
        let candidate = entry.path().join("out").join(arch).join("WebView2Loader.dll");
        if candidate.is_file() {
            let dest = profile_dir.join("WebView2Loader.dll");
            if let Err(err) = std::fs::copy(&candidate, &dest) {
                eprintln!("cargo:warning=Не удалось скопировать WebView2Loader.dll: {err}");
            }
            break;
        }
    }
}

fn embed_windows_resources(ico_path: &Path) {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set("ProductName", "Контур GX");
    res.set("FileDescription", "Контур GX — Защищённый браузер");
    res.set("CompanyName", "Kontur GX");
    res.set("LegalCopyright", "Copyright (c) 2026 Kontur GX");
    res.set("FileVersion", env!("CARGO_PKG_VERSION"));
    res.set("ProductVersion", env!("CARGO_PKG_VERSION"));

    if let Some(icon_str) = ico_path.to_str() {
        res.set_icon(icon_str);
    }

    res.set_manifest(
        r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <asmv3:application>
    <asmv3:windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </asmv3:windowsSettings>
  </asmv3:application>
</assembly>"#,
    );

    if let Err(err) = res.compile() {
        eprintln!("cargo:warning=Ошибка компиляции ресурсов Windows: {err}");
    }
}



fn generate_neon_hexagon_ico(path: &Path) -> std::io::Result<()> {
    const SIZE: usize = 64;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];

    let cx = (SIZE as f32) * 0.5;
    let cy = (SIZE as f32) * 0.5;
    let outer_r = 25.5_f32;
    let inner_r = 18.0_f32;

    for y in 0..SIZE {
        for x in 0..SIZE {
            let dx = (x as f32 + 0.5) - cx;
            let dy = (y as f32 + 0.5) - cy;
            let dist_hex = hex_sdf(dx, dy, outer_r);
            let dist_inner = hex_sdf(dx, dy, inner_r);

            let idx = (y * SIZE + x) * 4;

            // Тёмная подложка внутри шестиугольника
            let bg_alpha = smoothstep(1.2, -1.2, dist_hex);
            // Неоновый контур
            let ring_dist = dist_hex.abs();
            let neon_core = smoothstep(2.4, 0.0, ring_dist);
            let neon_glow = smoothstep(7.0, 0.0, ring_dist) * 0.65;
            // Внутренний акцентный контур
            let inner_ring = smoothstep(1.6, 0.0, dist_inner.abs()) * 0.85;

            let t = ((x as f32 / SIZE as f32) + (y as f32 / SIZE as f32)) * 0.5;
            // Градиент от цианового (#00F5FF) к неоново-фиолетовому (#BD00FF)
            let neon_r = (0.0 * (1.0 - t) + 189.0 * t).clamp(0.0, 255.0);
            let neon_g = (245.0 * (1.0 - t) + 40.0 * t).clamp(0.0, 255.0);
            let neon_b = 255.0_f32;

            let mut r = 10.0 * bg_alpha;
            let mut g = 14.0 * bg_alpha;
            let mut b = 26.0 * bg_alpha;

            let glow_factor = (neon_core + neon_glow + inner_ring).clamp(0.0, 1.0);
            r = r * (1.0 - glow_factor) + neon_r * glow_factor;
            g = g * (1.0 - glow_factor) + neon_g * glow_factor;
            b = b * (1.0 - glow_factor) + neon_b * glow_factor;

            let alpha = (bg_alpha.max(neon_core).max(neon_glow)).clamp(0.0, 1.0);

            rgba[idx] = r.round() as u8;
            rgba[idx + 1] = g.round() as u8;
            rgba[idx + 2] = b.round() as u8;
            rgba[idx + 3] = (alpha * 255.0).round() as u8;
        }
    }

    write_ico_file(path, SIZE as u32, SIZE as u32, &rgba)
}

fn hex_sdf(px: f32, py: f32, radius: f32) -> f32 {
    // Расстояние до правильного шестиугольника (pointy-top)
    let kx = -0.866_025_4_f32;
    let ky = 0.5_f32;
    let kz = 0.577_350_26_f32;

    let mut x = px.abs();
    let mut y = py.abs();
    let dot = 2.0 * (kx * x + ky * y).min(0.0);
    x -= dot * kx;
    y -= dot * ky;
    x -= x.clamp(-kz * radius, kz * radius);
    y -= radius;
    (x * x + y * y).sqrt() * y.signum()
}

fn smoothstep(edge0: f32, edge1: f32, x: f32) -> f32 {
    let t = ((x - edge0) / (edge1 - edge0)).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

fn write_ico_file(path: &Path, width: u32, height: u32, rgba: &[u8]) -> std::io::Result<()> {
    let file = File::create(path)?;
    let mut w = BufWriter::new(file);

    let pixel_bytes = width * height * 4;
    let and_row_bytes = width.div_ceil(32) * 4;
    let and_mask_bytes = and_row_bytes * height;
    let dib_header_size = 40_u32;
    let image_size = dib_header_size + pixel_bytes + and_mask_bytes;

    // ICONDIR (6 bytes)
    w.write_all(&0_u16.to_le_bytes())?; // Reserved
    w.write_all(&1_u16.to_le_bytes())?; // Type: 1 = ICO
    w.write_all(&1_u16.to_le_bytes())?; // Count: 1 image

    // ICONDIRENTRY (16 bytes)
    w.write_all(&[width as u8, height as u8, 0, 0])?;
    w.write_all(&1_u16.to_le_bytes())?; // Color planes
    w.write_all(&32_u16.to_le_bytes())?; // Bits per pixel
    w.write_all(&image_size.to_le_bytes())?;
    w.write_all(&22_u32.to_le_bytes())?; // Offset (6 + 16)

    // BITMAPINFOHEADER (40 bytes)
    w.write_all(&dib_header_size.to_le_bytes())?;
    w.write_all(&(width as i32).to_le_bytes())?;
    w.write_all(&((height * 2) as i32).to_le_bytes())?; // XOR + AND masks
    w.write_all(&1_u16.to_le_bytes())?; // Planes
    w.write_all(&32_u16.to_le_bytes())?; // BitCount
    w.write_all(&0_u32.to_le_bytes())?; // Compression: BI_RGB
    w.write_all(&pixel_bytes.to_le_bytes())?;
    w.write_all(&0_i32.to_le_bytes())?; // XPelsPerMeter
    w.write_all(&0_i32.to_le_bytes())?; // YPelsPerMeter
    w.write_all(&0_u32.to_le_bytes())?; // ClrUsed
    w.write_all(&0_u32.to_le_bytes())?; // ClrImportant

    // BGRA пиксели снизу вверх
    for row in (0..height as usize).rev() {
        for col in 0..width as usize {
            let i = (row * width as usize + col) * 4;
            let bgra = [rgba[i + 2], rgba[i + 1], rgba[i], rgba[i + 3]];
            w.write_all(&bgra)?;
        }
    }

    // AND-маска (все нули, так как используется 32-битная альфа)
    let and_mask = vec![0u8; and_mask_bytes as usize];
    w.write_all(&and_mask)?;
    w.flush()?;
    Ok(())
}
