import { expect, open, test } from "nsh/test";

test("composes NDEF records, Wi-Fi/OOB tags, ISO 7816-4 APDUs, Type 4 CC, and ATR/PC-SC diagnostics", async () => {
  const app = await open("./App.tsx", { platform: "linux", width: 1080, height: 740 });

  // KPI strip + default URI NDEF Composer + NTAG213/215/216 capacity bars
  await app.waitFor("text:NFC Studio");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes("URI: https://www.example.org/nfc")),
    { timeout: 5000 },
  );
  expect(app.texts().some((line) => line === "NTAG213")).toBe(true);
  expect(app.texts().some((line) => line === "NTAG215")).toBe(true);
  expect(app.texts().some((line) => line === "NTAG216")).toBe(true);
  expect(app.texts().some((line) => line === "ALL FIT")).toBe(true);

  // Switch NDEF Composer to SmartPoster and AAR
  await app.press("SmartPoster");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes("Smart Poster: https://www.example.org/poster")),
    { timeout: 5000 },
  );
  await app.press("AAR");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes("Android App: dev.nsh.nfc.studio")),
    { timeout: 5000 },
  );

  // Switch to Wi-Fi & OOB Tags tab and verify WPA3-SAE -> WPA2 security badge & BT OOB
  await app.press("Wi-Fi & OOB Tags");
  await app.waitUntil(
    () => app.texts().some((line) => line === "Studio-NFC-5G"),
    { timeout: 5000 },
  );
  expect(app.texts().some((line) => line === "WPA3-SAE")).toBe(true);
  expect(app.texts().some((line) => line === "01:23:45:67:89:AB")).toBe(true);
  await app.press("Open");
  await app.waitUntil(
    () => app.texts().some((line) => line === "Open (Unencrypted)"),
    { timeout: 5000 },
  );

  // Switch to ISO 7816-4 & Type 4 tab: Case 4S/Case 2E, SW1/SW2 9000 OK, and CC E103 parser
  await app.press("ISO 7816-4 & Type 4");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes("00 A4 04 00 07 D2 76 00 00 85 01 01 00")),
    { timeout: 5000 },
  );
  expect(app.texts().some((line) => line === "9000 OK")).toBe(true);
  expect(app.texts().some((line) => line === "v2.0")).toBe(true);
  await app.press("Case 2E");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes("Case 2E · READ BINARY Extended")),
    { timeout: 5000 },
  );
  await app.press("Read-Only 1024B");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes("0xE104 (Max 1024 B)")),
    { timeout: 5000 },
  );

  // Switch to ATR & PC/SC Reader tab: MIFARE 1K -> DESFire, live PC/SC probe, mobile contracts
  await app.press("ATR & PC/SC Reader");
  await app.waitUntil(
    () => app.texts().some((line) => line === "MIFARE Classic 1K"),
    { timeout: 5000 },
  );
  expect(app.texts().some((line) => line === "TCK VALID")).toBe(true);
  expect(app.texts().some((line) => line.includes("IOS · CoreNFC"))).toBe(true);
  expect(app.texts().some((line) => line.includes("ANDROID · android.nfc.NfcAdapter"))).toBe(true);
  await app.press("DESFire");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes("MIFARE DESFire")),
    { timeout: 5000 },
  );
});
