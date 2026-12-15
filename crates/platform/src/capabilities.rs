/// Static summary of OS integration backends for the current build target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformCapabilities {
    pub os: &'static str,
    pub keyring_backend: &'static str,
    pub notifications_backend: &'static str,
    pub tray_backend: &'static str,
    pub audio_backend: &'static str,
}

impl PlatformCapabilities {
    pub fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self {
                os: "linux",
                keyring_backend: "secret-service",
                notifications_backend: "dbus-freedesktop",
                tray_backend: "ksni-sni",
                audio_backend: "pipewire-pulse-alsa",
            }
        }
        #[cfg(target_os = "windows")]
        {
            Self {
                os: "windows",
                keyring_backend: "windows-credential-manager",
                notifications_backend: "winrt-toast",
                tray_backend: "tray-icon-win32",
                audio_backend: "wasapi",
            }
        }
        #[cfg(target_os = "macos")]
        {
            Self {
                os: "macos",
                keyring_backend: "keychain",
                notifications_backend: "usernotifications",
                tray_backend: "tray-icon-appkit",
                audio_backend: "coreaudio",
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            Self {
                os: std::env::consts::OS,
                keyring_backend: "unknown",
                notifications_backend: "unknown",
                tray_backend: "unknown",
                audio_backend: "unknown",
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_are_non_empty() {
        let caps = PlatformCapabilities::current();
        assert!(!caps.os.is_empty());
        assert!(!caps.keyring_backend.is_empty());
        assert!(!caps.notifications_backend.is_empty());
        assert!(!caps.tray_backend.is_empty());
        assert!(!caps.audio_backend.is_empty());
    }
}
