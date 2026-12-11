//! OS-native accent color detection and dynamic `<iframe sandbox srcdoc>` theme CSS generation.

/// Detect the real OS accent color via native platform APIs:
/// - Windows: Win32 `DwmGetColorizationColor` (`dwmapi.dll`)
/// - macOS: `defaults read -g AppleAccentColor`
/// - Linux: GNOME/XDG `accent-color`
pub fn detect_system_accent_color() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        #[link(name = "dwmapi")]
        unsafe extern "system" {
            fn DwmGetColorizationColor(pcr_colorization: *mut u32, pf_opaque_blend: *mut i32) -> i32;
        }
        let mut argb: u32 = 0;
        let mut opaque: i32 = 0;
        let hr = unsafe { DwmGetColorizationColor(&mut argb, &mut opaque) };
        if hr == 0 {
            let r = (argb >> 16) & 0xff;
            let g = (argb >> 8) & 0xff;
            let b = argb & 0xff;
            return Some(format!("#{r:02x}{g:02x}{b:02x}"));
        }
        None
    }

    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("defaults")
            .args(["read", "-g", "AppleAccentColor"])
            .output()
            .ok()?;
        if !out.status.success() {
            return Some("#007aff".into());
        }
        let code = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let hex = match code.as_str() {
            "-1" => "#8e8e93", // Graphite
            "0" => "#ff3b30",  // Red
            "1" => "#ff9500",  // Orange
            "2" => "#ffcc00",  // Yellow
            "3" => "#34c759",  // Green
            "4" => "#007aff",  // Blue
            "5" => "#af52de",  // Purple
            "6" => "#ff2d55",  // Pink
            _ => "#007aff",
        };
        Some(hex.into())
    }

    #[cfg(target_os = "linux")]
    {
        let out = std::process::Command::new("gsettings")
            .args(["get", "org.gnome.desktop.interface", "accent-color"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let name = String::from_utf8_lossy(&out.stdout)
            .trim()
            .trim_matches('\'')
            .to_string();
        let hex = match name.as_str() {
            "blue" => "#3584e4",
            "teal" => "#2190a4",
            "green" => "#3a944a",
            "yellow" => "#c88800",
            "orange" => "#ed5b00",
            "red" => "#e62d42",
            "pink" => "#d56199",
            "purple" => "#9141ac",
            "slate" => "#6f8396",
            _ => return None,
        };
        Some(hex.into())
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

/// Sanitize a hex color string to `#rrggbb`, falling back to `#4f46e5`.
pub fn normalize_hex_color(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.len() == 7
        && trimmed.starts_with('#')
        && trimmed[1..].chars().all(|c| c.is_ascii_hexdigit())
    {
        trimmed.to_ascii_lowercase()
    } else {
        "#4f46e5".into()
    }
}

/// Generate dynamic CSS injected into `<iframe sandbox srcdoc>` so email HTML
/// seamlessly matches the active MDUI theme (`light` / `dark` / `auto`) and OS accent color.
pub fn build_mail_frame_css(theme: &str, accent_hex: &str) -> String {
    let accent = normalize_hex_color(accent_hex);
    let base = format!(
        ":root{{--nm-accent:{accent};--nm-bg:#ffffff;--nm-fg:#1c1b1f;--nm-muted:#49454f;--nm-surface:#f3f4f6;--nm-border:#e0e2ec}}\
         body{{margin:0;padding:12px 14px;font-family:system-ui,-apple-system,'Segoe UI',Roboto,'Noto Sans SC',sans-serif;line-height:1.65;word-break:break-word;background:var(--nm-bg);color:var(--nm-fg)}}\
         a{{color:var(--nm-accent);text-decoration-thickness:1.5px}}\
         blockquote{{margin:12px 0;padding:6px 14px;border-left:3px solid var(--nm-accent);background:var(--nm-surface);color:var(--nm-muted);border-radius:0 8px 8px 0}}\
         pre,code{{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--nm-surface);border-radius:6px}}\
         code{{padding:1px 5px;font-size:.9em}}\
         pre{{padding:12px;white-space:pre-wrap;border:1px solid var(--nm-border)}}\
         hr{{border:0;border-top:1px solid var(--nm-border);margin:16px 0}}\
         img{{max-width:100%;height:auto;border-radius:6px}}\
         table{{border-collapse:collapse;max-width:100%}}\
         th,td{{border:1px solid var(--nm-border);padding:6px 10px}}"
    );

    let dark_vars = "--nm-bg:#141218;--nm-fg:#e6e0e9;--nm-muted:#cac4d0;--nm-surface:#211f26;--nm-border:#49454f";
    match theme {
        "dark" => format!(":root{{color-scheme:dark}}{base}:root{{{dark_vars}}}"),
        "light" => format!(":root{{color-scheme:light}}{base}"),
        _ => format!(
            ":root{{color-scheme:light dark}}{base}@media (prefers-color-scheme:dark){{:root{{{dark_vars}}}}}"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_dark_and_auto_frame_css_with_accent() {
        let dark = build_mail_frame_css("dark", "#1e88e5");
        assert!(dark.contains("color-scheme:dark"));
        assert!(dark.contains("--nm-accent:#1e88e5"));
        assert!(dark.contains("--nm-bg:#141218"));

        let auto = build_mail_frame_css("auto", "#00aa88");
        assert!(auto.contains("@media (prefers-color-scheme:dark)"));
        assert!(auto.contains("--nm-accent:#00aa88"));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn detects_windows_dwm_accent_color() {
        if let Some(hex) = detect_system_accent_color() {
            assert_eq!(hex.len(), 7);
            assert!(hex.starts_with('#'));
        }
    }
}
