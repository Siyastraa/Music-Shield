# Music Shield — Music-only compatibility build

## Scope
This build is configured for Spotify and YouTube Music only. Android's per-app VPN allowlist routes only the selected installed music apps through a local on-device tunnel. Other apps are not selected.

## Important limitation
This build intentionally does not block, hide, mute, skip, rewrite, or interfere with advertisements or playback in Spotify or YouTube Music. It is a compatibility-focused local VPN shell, not an ad-free music tool. No implementation can guarantee that a third-party service will not flag an account when its ads or playback rules are circumvented. For ad-free playback, use the service's official paid plan or an officially supported ad-free option.

## Privacy and network behavior
- No remote VPN server is used; the tunnel relays traffic through the device's underlying network.
- No TLS interception or certificate installation.
- No media-session or notification-listener access.
- No ad response stripping, ad URL interception, volume muting, or auto-skip.
- QUIC/UDP traffic is relayed instead of deliberately rejected to force TCP fallback.
- Only the selected apps are added with Android `addAllowedApplication()`.

## Known engineering limitations
This project contains a custom IPv4 user-space VPN relay. It is not a production-grade VPN implementation and has not been verified on physical Android devices in this environment. Before daily use, build and test on target Android versions and devices. In particular, test IPv4/IPv6 behavior, DNS, long-running streams, network handover, battery use, and recovery after process death. If playback or sign-in behaves unexpectedly, stop the VPN and use the music app directly.

## Build
1. Open the `MusicShield` folder in Android Studio.
2. Use JDK 17 or 21 and install Android SDK Platform 35.
3. Run `gradlew.bat testDebugUnitTest assembleDebug` on Windows, or `./gradlew testDebugUnitTest assembleDebug` on macOS/Linux.
4. Install the resulting debug APK from `app/build/outputs/apk/debug/app-debug.apk`.

## Permissions
The app needs Android VPN consent to create the local tunnel. It does not require notification-listener access. Android may ask for notification permission to display the ongoing foreground-service notification.

## Project status
The original desktop/JVM tests do not establish that this modified Android build works on a physical device. Run the Android build and device test plan before relying on it.
