# TIREXNET for iOS (SwiftUI preview)

Same design (Paper & Burgundy, light + dark) and the same server/account flows as the other apps: paste share links, ping,
rename/delete, sign in to PasarGuard / AliPanel (`https://netherrap.extraservices.ir:8444`), synced servers.
Data lives in the iOS Keychain.

## What is NOT included
**There is no VPN tunnel.** The Connect orb explains this. A real tunnel needs (1) a Packet Tunnel Network Extension, which
requires a paid Apple Developer Program membership (free Apple IDs cannot use it) and (2) an iOS build of Xray-core / the other
engines. Neither can be produced or tested in this repository's CI today.

## Build
CI (`.github/workflows/build-ios.yml`) generates the project with XcodeGen (`ios/project.yml`), runs the unit tests on a
simulator and uploads an unsigned `.ipa`. Sideload it with AltStore/Sideloadly (free Apple ID: expires after 7 days).
Locally: `brew install xcodegen && cd ios && xcodegen && open TIREXNET.xcodeproj`.
