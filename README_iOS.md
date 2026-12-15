# AA Service Port & Lighthouse for iOS (`fpga-test-iOS`)

Native iOS (iPhone & iPad) implementation of **both** **AA Service Port Gateway** and **AA Lighthouse**, wire-compatible with `fpga-test/server.js` (`v2.6.1`) and unmodified Nexys A7 hardware FPGA bitstream **`AA_wrapper_stableAA_E.bit`** for 1-node and 2+ node Internet FPGA Rings (`Nodes = 2+`).

---

## 1. Why a Native iOS App Is Required (and the $99 Apple Developer Account)

- **Safari / Web PWAs on iOS cannot open raw UDP sockets (`dgram`)** to do STUN UDP port discovery, UDP hole punching (`AA_STAGE3_GW_PUNCH` / `AA_STAGE2_FPGA_HELLO`), or direct UDP datagram exchange with an imprinted FPGA on port `5000`.
- This native Swift app uses a **single dual-stack POSIX BSD UDP socket (`UDPTransport.swift`, port `3000`)** with automatic IPv4 + Cellular IPv6 NAT64 synthesis (`getaddrinfo` + `64:ff9b::` decoding) so the iPhone communicates directly over UDP with the Lighthouse (`:3000`), its Imprinted FPGA (`:5000`), and its Upstream Ring FPGA (`:5000`) over both Wi-Fi and 5G/LTE Cellular — strictly over the public Internet, with **zero third-party CocoaPods/SPM dependencies**.

### Apple Signing Options (Free vs. $99/year)
| Distribution Goal | Account Needed | Details |
| :--- | :--- | :--- |
| **Test on your own iPhone via USB (immediate)** | **Free Apple ID** ($0) | Open `ios/AAServicePort.xcodeproj` in Xcode on a Mac, plug in your iPhone, select your Personal Team, and press **Run**. Works immediately; expires after **7 days** (re-run from Xcode to renew). |
| **Install on other people's iPhones (TestFlight) or App Store** | **Apple Developer Program** ($99/year) | Required to upload builds to **TestFlight** (up to 10,000 external testers, 90-day builds, no Mac needed on testers' devices) or publish publicly on the **App Store**. |

> **Building from Windows:** Apple requires macOS + Xcode to compile and sign `.ipa` binaries. You can copy `fpga-test-iOS/ios/` to a Mac, rent an hourly Mac cloud machine (e.g., MacStadium / AWS EC2 Mac), or push to GitHub and use **Xcode Cloud** (included with the $99 Apple Developer account).

---

## 2. What Is Included in `fpga-test-iOS/`

### Native iOS Xcode Project (`ios/`)
- `ios/AAServicePort.xcodeproj` — Ready-to-open Xcode 14–17 project (iOS 16.0+, Universal iPhone/iPad, Bundle ID `com.xlyns.ultraweb.ios`, shared `AAServicePort` scheme, zero external dependencies).
- `ios/AAServicePort/AAEngine.swift` — Full Stage 1 / 2 / 3 / 4 protocol engine for **both** `AA_SERVICE_PORT` and `AA_LIGHTHOUSE` (runtime switchable via the top segmented bar!):
  - STUN (`stun.l.google.com:19302`, `stun.cloudflare.com:3478`) + `api.ipify.org` + Caddy HTTPS (`:9000`) / HTTP (`:3000`) registration.
  - Alternating FPGA-Gateway Ring for 2+ FPGAs (`AA_wrapper_stableAA_E.bit`): upstream FPGA NAT punch (`AA_STAGE2_FPGA_HELLO`), raw Policy A loopback relay (`0xAA55` & plain text), Policy C ring search & file delivery (`0xAA56`), Policy B `?` BRAM isolation + 1024×512B BRAM capture.
  - Adaptive intercontinental RTT EWMA (`600–3000 ms`) and `AA_FPGA_SLOWDOWN` backpressure pacing.
- `ios/AAServicePort/UDPTransport.swift` — Dual-stack POSIX BSD UDP socket (Wi-Fi IPv4 + Cellular IPv6 NAT64 compliant for App Store review).
- `ios/AAServicePort/AAFileManager.swift` — Exposes `Documents/AA` and `Documents/AA/Ultra/RingFiles/` directly in the iOS **Files** app (`UIFileSharingEnabled` + `LSSupportsOpeningDocumentsInPlace`), plus iOS Folder Picker (`UIDocumentPickerViewController`) and quick test-file creation.
- `ios/AAServicePort/LocalWebServer.swift` — Zero-dependency `Network.framework` HTTP/1.1 + SSE server serving the familiar AA UI to `WKWebView` and exposing all REST endpoints (`/topology`, `/events`, `/gateway-config`, `/ring-search`, `/fpga`, `/lighthouse-register-gateway`, etc.).
- `ios/AAServicePort/ContentView.swift` & `AAServicePortApp.swift` — Native SwiftUI toolbar (`Service Port | Lighthouse` role switcher, `Files` drawer, `Keep Awake` screen lock prevention, native Share Sheet for returned files, and automatic NAT re-punch on foreground resume).
- `ios/AAServicePort/Assets.xcassets/` — Verified `1024×1024` opaque 24-bit RGB App Store icon (`AppIcon-1024.png`).

### Modified Web / Node Reference Files (`fpga-test-iOS/`)
- `server.js` (`v2.6.1-iOS`) — Cross-platform Allowed Directory (`~/AA` on macOS/Linux), mobile touch-friendly responsive UI, and hardened 2-node alternating-ring `upstreamFpgaAckTs` / Stage-4 check.
- `FPGA-feeder.html` (`v2.6.1-iOS`) — Fixed iOS `apple-touch-icon.png` / `site.webmanifest` links, added `viewport-fit=cover`, 44 px coarse touch targets, and 16 px input sizing to prevent iOS Safari focus zoom.
- `package.json`, `site.webmanifest`, `main.js` — Updated for iOS release `2.6.1`.

---

## 3. Building & Installing in Xcode

1. Copy the `fpga-test-iOS/ios/` folder to a Mac with Xcode 15 or 16+.
2. Double-click **`AAServicePort.xcodeproj`**.
3. Select the **`AAServicePort`** target → **Signing & Capabilities**:
   - Check **Automatically manage signing**.
   - Select your **Team** (Free Apple ID for personal USB test, or your $99 Apple Developer Team for TestFlight / App Store).
   - If Xcode says the Bundle Identifier is already taken, change `com.xlyns.ultraweb.ios` to your unique reverse-DNS ID (e.g. `com.xlyns.aaserviceport.ios`).
4. **Run on iPhone (USB):** Connect your iPhone, select it in the top destination bar, and press **⌘R** (first time on iPhone: *Settings → General → VPN & Device Management → Trust Developer*).
5. **Upload to TestFlight / App Store ($99 account):**
   - Select **Any iOS Device (arm64)** in the destination bar.
   - Menu: **Product → Archive**.
   - Click **Distribute App → App Store Connect → Upload** (takes ~5 minutes; then invite testers via TestFlight in App Store Connect).

---

## 4. Running the 2-Node FPGA Ring Test (`Nodes = 2`)

Example topology:
- **Lighthouse (`L`)**: Running on `xlyns.ddns.net` (Windows laptop `--lighthouse`, OR an iPhone switched to **Lighthouse** mode with port forwarding/DDNS).
- **Node 1**: Windows Laptop (`G_0`) on Wi-Fi 1 + FPGA 1 (`F_0`, public IP e.g. `73.53.114.206:5000`).
- **Node 2**: iPhone running **AA Service Port** (`G_1`) on Cafe Wi-Fi or 5G Cellular + FPGA 2 (`F_1`, public IP e.g. `X.Y.Z.W:5000`).

### Step-by-Step Test
1. **Register both FPGAs on the single Lighthouse (`L`)**:
   - Enter `F_0:5000` and `F_1:5000` in **Master List of Servant FPGA Ports** (or use **Register FPGA (+)** for the second FPGA) and start the schedule.
   - Wait until Lighthouse shows **`Online FPGAs: 2 / 2`**.
2. **Prepare a searchable file on the iPhone (`G_1`)**:
   - Tap **Files** in the top-right bar of the iOS app.
   - Use **Save Test File to AA/** (e.g., `Order.txt` containing `"1 warm butter croissant from iOS Node 2"`) OR drop any file into the iOS **Files** app under **On My iPhone → AA Service Port → AA**.
3. **Imprint both Gateways**:
   - On Windows Laptop (`G_0`): Select/enter `F_0:5000` → **Apply Imprint (Stage 3)**.
   - On iPhone (`G_1`): Verify **AA Lighthouse Address** (`xlyns.ddns.net:3000`), wait for `Online FPGAs` to populate (or tap **Ping Lighthouse**), select `F_1:5000` → **Apply Imprint (Stage 3)**.
   - Lighthouse automatically re-orchestrates the **2-Node Alternating Ring** (`F_0 -> G_1 -> F_1 -> G_0 -> F_0`). Both Gateways punch their own imprinted FPGA (`Stage 3`) and their upstream FPGA (`Stage 2`), locking **STAGE4_AUTONOMOUS**.
4. **Test 2-Node Search & File Delivery**:
   - On Windows (`G_0`), search **`croissant`** with **Return matching files** checked:
     - Token travels `G_0 -> F_0 -> G_1 (iPhone) -> F_1 -> G_0`.
     - iPhone (`G_1`) matches `AA/Order.txt` and streams it back over `F_1 -> G_0` in `0xAA56` chunks into Windows `Ultra/RingFiles/<searchId>/Order.txt`!
   - Reverse test: On iPhone (`G_1`), search **`blue`** (or a file in Windows `C:\AA`) with **Return matching files** checked:
     - Windows (`G_0`) matches `stripes.txt` and streams it across `F_0 -> G_1` into the iPhone's **`Documents/AA/Ultra/RingFiles/<searchId>/`**!
     - Tap the download link in the app (or tap **Files** in the top bar) to open/preview/AirDrop the returned file, or view it in the iOS **Files** app!
5. **Keep Screen Awake**: Leave the orange sun icon enabled in the top bar during active ring tests so iOS does not suspend the UDP socket.
