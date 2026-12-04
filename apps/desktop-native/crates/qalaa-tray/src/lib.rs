//! The parts of Qalaa's tray process that don't touch the operating system,
//! so they can be tested anywhere:
//!
//! - [`link`]: checking a `qalaa://safepay` link from the browser extension.
//! - [`words`]: the notification and menu words, in English and Arabic.
//! - [`status`]: what the tray icon says about the background service.
//! - [`restart`]: when the tray may start the background service again.
//! - [`lock`]: one tray per user.
//!
//! The business rules stay in the background service: which events become
//! notices (core/notification-service.ts), what SafePay opens
//! (core/safepay-service.ts). This crate only shows and forwards.

pub mod link;
pub mod lock;
pub mod restart;
pub mod status;
pub mod words;

/// The interface language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Ar,
}

impl Lang {
    /// The service's setting ("en", "ar" or "auto"), falling back to `QALAA_LANG` and `LANG`.
    pub fn from_setting(setting: Option<&str>) -> Self {
        let pick = match setting {
            Some("en") => return Lang::En,
            Some("ar") => return Lang::Ar,
            _ => std::env::var("QALAA_LANG").or_else(|_| std::env::var("LANG")).unwrap_or_default(),
        };
        if pick.to_ascii_lowercase().starts_with("ar") {
            Lang::Ar
        } else {
            Lang::En
        }
    }
}

/// The tray icon, drawn here so no image files ship: a filled disc in the semantic colour
/// (emerald protected, amber attention, crimson at risk, grey without the service) with a
/// light ring, RGBA, `size` × `size`.
pub fn icon_rgba(state: &str, size: u32) -> Vec<u8> {
    let (r, g, b) = match state {
        "protected" => (0x10, 0xB9, 0x81),
        "attention" => (0xF5, 0x9E, 0x0B),
        "at_risk" => (0xEF, 0x44, 0x44),
        _ => (0x6B, 0x72, 0x80),
    };
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    let c = (size as f32 - 1.0) / 2.0;
    let outer = size as f32 / 2.0;
    for y in 0..size {
        for x in 0..size {
            let d = ((x as f32 - c).powi(2) + (y as f32 - c).powi(2)).sqrt();
            // Anti-aliased edge; a 2-pixel light ring inside the edge.
            let alpha = (outer - d).clamp(0.0, 1.0);
            let ring = d > outer - 3.0;
            let (pr, pg, pb) = if ring { (0xF8, 0xFA, 0xFC) } else { (r, g, b) };
            out.extend_from_slice(&[pr, pg, pb, (alpha * 255.0).round() as u8]);
        }
    }
    out
}

#[cfg(test)]
mod icon_tests {
    use super::icon_rgba;

    #[test]
    fn draws_a_disc_in_the_state_colour() {
        let size = 32;
        let px = |img: &[u8], x: u32, y: u32| img[((y * size + x) * 4) as usize..][..4].to_vec();
        let protected = icon_rgba("protected", size);
        assert_eq!(protected.len(), (size * size * 4) as usize);
        assert_eq!(px(&protected, 16, 16), vec![0x10, 0xB9, 0x81, 255]);
        assert_eq!(px(&protected, 0, 0)[3], 0, "corners are transparent");
        assert_eq!(px(&icon_rgba("at_risk", size), 16, 16)[..3], [0xEF, 0x44, 0x44]);
        assert_eq!(px(&icon_rgba("offline", size), 16, 16)[..3], [0x6B, 0x72, 0x80]);
    }
}
