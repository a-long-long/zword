use zword_gui::paths::TITLE;

#[test]
fn preview_identity_and_user_instructions_match_the_release() {
    assert_eq!(TITLE, "Zword 0.2.5 preview");
    let readme = include_str!("../README.md");
    for term in ["Windows", "macOS", "Linux", "--bin zword-mcp", "0.2.5"] {
        assert!(readme.contains(term));
    }
    for text in [
        readme,
        include_str!("../NOTICES.md"),
        include_str!("../scripts/notices.rs"),
    ] {
        assert!(!text.to_ascii_lowercase().contains("private"));
    }
}

#[test]
fn artwork_has_no_manifest_and_the_logo_pixels_are_unchanged() {
    use sha2::{Digest, Sha256};
    let logo = include_bytes!("../assets/zword-logo.png");
    for bytes in [
        logo.as_slice(),
        include_bytes!("../assets/zword-window.png").as_slice(),
        include_bytes!("../assets/zword.ico").as_slice(),
    ] {
        assert!(!bytes.windows(4).any(|w| matches!(w, b"caBX" | b"c2pa")));
    }
    let mut image = eframe::icon_data::from_png_bytes(logo).unwrap();
    assert_eq!((image.width, image.height), (1254, 1254));
    // Original Windows bitmap in BGRA byte order.
    let (pixels, tail) = image.rgba.as_chunks_mut::<4>();
    assert!(tail.is_empty());
    for pixel in pixels {
        pixel.swap(0, 2);
    }
    assert_eq!(
        format!("{:X}", Sha256::digest(&image.rgba)),
        "4D03B28F2E7E6A6FE7FC2C27EF2C5CB39E4C3693A4CA25C865A99113F9E7E9B0"
    );
}

#[path = "../scripts/verify_release.rs"]
mod verify_release;

#[test]
fn packaging_detects_the_actual_compiled_qa_hook() {
    let bytes = std::fs::read(env!("CARGO_BIN_EXE_zword-gui")).unwrap();
    assert_eq!(verify_release::check(&bytes).is_err(), cfg!(feature = "qa"));
    #[cfg(windows)]
    {
        let product: Vec<u8> = TITLE.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(
            bytes.windows(product.len()).any(|w| w == product),
            "Missing Windows product version"
        );
    }
}
