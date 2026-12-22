#!/bin/sh
# Builds build/AtherosWifi.app (menu-bar app) with the Command Line Tools' swiftc, ad-hoc signed.
set -e
cd "$(dirname "$0")/.."
APP=build/AtherosWifi.app
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"
swiftc -O -swift-version 5 -target x86_64-apple-macos13.0 -o "$APP/Contents/MacOS/AtherosWifiMenu" app/AtherosWifiMenu.swift
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>local.atheroswifi.menu</string>
  <key>CFBundleName</key><string>AtherosWifi</string>
  <key>CFBundleExecutable</key><string>AtherosWifiMenu</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.1</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSUIElement</key><true/>
</dict></plist>
PLIST
codesign --force -s - "$APP"
echo "built $APP"
