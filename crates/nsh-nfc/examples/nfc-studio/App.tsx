import { computed, mount, platform, Scroll, signal, Text, View, windowSize } from "nsh";
import { Input } from "nsh/base";
import { Window } from "nsh/desktop";
import {
  Nfc,
  type BluetoothOobRecord,
  type CapabilityContainer,
  type CommandApdu,
  type DecodedRecordSummary,
  type NdefRecord,
  type ParsedAtr,
  type PcscProbeResult,
  type ResponseApdu,
  type SmartPosterAction,
  type TagCapacityCheck,
  type TextEncoding,
  type Type2TagModel,
  type WifiAuthType,
  type WifiConfig,
  type WifiEncryptionType,
} from "nsh-nfc";
import {
  Badge,
  type BadgeTone,
  EmptyState,
  KeyValueRow,
  KpiCard,
  MeterBar,
  NavItem,
  PillButton,
  SectionCard,
} from "./components";

type TabId = "composer" | "wifi_oob" | "apdu_type4" | "atr_pcsc";
type ComposerMode = "uri" | "text" | "smartPoster" | "aar" | "mime";
type ApduPresetId = "case1" | "case2s" | "case2e" | "case3s" | "case3e" | "case4s" | "case4e";

const PRESET_CC_WRITABLE = "00 0F 20 00 3B 00 34 04 06 E1 04 00 FF 00 00";
const PRESET_CC_READONLY = "00 0F 20 00 3B 00 34 04 06 E1 04 04 00 00 FF";

const PRESET_ATR_MIFARE_1K = "3B 8F 80 01 80 4F 0C A0 00 00 03 06 03 00 01 00 00 00 00 6A";
const PRESET_ATR_NTAG = "3B 8F 80 01 80 4F 0C A0 00 00 03 06 03 00 03 00 00 00 00 68";
const PRESET_ATR_DESFIRE = "3B 81 80 01 80 80";
const PRESET_ATR_FELICA = "3B 8F 80 01 80 4F 0C A0 00 00 03 06 11 00 3B 00 00 00 00 42";

const PRESET_RESP_OK = "DE AD BE EF 90 00";
const PRESET_RESP_MORE = "01 02 03 04 61 10";
const PRESET_RESP_NOT_FOUND = "6A 82";
const PRESET_RESP_SECURITY = "69 82";
const PRESET_RESP_WRONG_LE = "6C 0F";

const NTAG_MODELS: Array<{ id: Type2TagModel; label: string; bytes: number }> = [
  { id: "ntag213", label: "NTAG213", bytes: 144 },
  { id: "ntag215", label: "NTAG215", bytes: 504 },
  { id: "ntag216", label: "NTAG216", bytes: 888 },
];

function utf8ToBytes(text: string): number[] {
  const bytes: number[] = [];
  for (let i = 0; i < text.length; i += 1) {
    let code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
        i += 1;
      }
    }
    if (code < 0x80) {
      bytes.push(code);
    } else if (code < 0x800) {
      bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code < 0x10000) {
      bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    } else {
      bytes.push(
        0xf0 | (code >> 18),
        0x80 | ((code >> 12) & 0x3f),
        0x80 | ((code >> 6) & 0x3f),
        0x80 | (code & 0x3f),
      );
    }
  }
  return bytes;
}

function wifiSecurityBadge(auth: WifiAuthType): { label: string; tone: BadgeTone } {
  switch (auth) {
    case "wpa3Sae":
      return { label: "WPA3-SAE", tone: "good" };
    case "wpa2Personal":
      return { label: "WPA2-Personal", tone: "accent" };
    case "wpa2Enterprise":
      return { label: "WPA2-Enterprise", tone: "accent" };
    case "wpaPersonal":
      return { label: "WPA-Personal", tone: "warn" };
    case "wpaEnterprise":
      return { label: "WPA-Enterprise", tone: "warn" };
    case "shared":
      return { label: "Shared WEP", tone: "danger" };
    case "open":
      return { label: "Open (Unencrypted)", tone: "danger" };
  }
}

function swTone(resp: ResponseApdu): BadgeTone {
  if (resp.isSuccess) return "good";
  if (resp.sw1 === 0x61 || resp.sw1 === 0x62 || resp.sw1 === 0x63) return "warn";
  return "danger";
}

function swLabel(resp: ResponseApdu): string {
  if (resp.isSuccess) return `${resp.statusHex} OK`;
  if (resp.sw1 === 0x61) return `${resp.statusHex} MORE`;
  if (resp.sw1 === 0x6c) return `${resp.statusHex} LE`;
  return `${resp.statusHex} ERR`;
}

function inferApduCase(cmd: CommandApdu): string {
  const hasData = cmd.data.length > 0;
  const extData = cmd.data.length > 255;
  const hasLe = cmd.le !== undefined && cmd.le !== null;
  const extLe = hasLe && (cmd.le ?? 0) > 256;
  if (!hasData && !hasLe) return "Case 1";
  if (!hasData && hasLe) return extLe ? "Case 2E" : "Case 2S";
  if (hasData && !hasLe) return extData ? "Case 3E" : "Case 3S";
  return extData || extLe ? "Case 4E" : "Case 4S";
}

function presetCommandApdu(preset: ApduPresetId): { title: string; command: CommandApdu } {
  switch (preset) {
    case "case1":
      return {
        title: "Case 1 · Empty SELECT MF",
        command: { cla: 0x00, ins: 0xa4, p1: 0x00, p2: 0x00, data: [] },
      };
    case "case2s":
      return {
        title: "Case 2S · READ BINARY CC (15B)",
        command: Nfc.readBinary(0, 15),
      };
    case "case2e":
      return {
        title: "Case 2E · READ BINARY Extended (Le=512)",
        command: Nfc.readBinary(0, 512),
      };
    case "case3s":
      return {
        title: "Case 3S · SELECT CC File (E103)",
        command: Nfc.selectFile(0xe103),
      };
    case "case3e":
      return {
        title: "Case 3E · UPDATE BINARY Extended (260B)",
        command: { cla: 0x00, ins: 0xd6, p1: 0x00, p2: 0x02, data: new Array(260).fill(0x5a) },
      };
    case "case4s":
      return {
        title: "Case 4S · SELECT NDEF AID (Le=256)",
        command: Nfc.selectNdefApplication(),
      };
    case "case4e":
      return {
        title: "Case 4E · Extended Command + Extended Le=512",
        command: {
          cla: 0x00,
          ins: 0x82,
          p1: 0x00,
          p2: 0x00,
          data: new Array(260).fill(0x33),
          le: 512,
        },
      };
  }
}

function formatHexPreview(hex: string, maxChars = 160): string {
  if (hex.length <= maxChars) return hex;
  return `${hex.slice(0, maxChars)} ... (${hex.length} chars)`;
}

function App() {
  const activeTab = signal<TabId>("composer");
  const pcscProbe = signal<PcscProbeResult>(Nfc.probePcsc());
  const mobileContracts = Nfc.mobileContracts();

  // ── NDEF Composer State ────────────────────────────────────────────────────────────────────
  const composerMode = signal<ComposerMode>("uri");
  const extraRecords = signal<NdefRecord[]>([]);

  const uriInput = signal<string>("https://www.example.org/nfc");
  const textInput = signal<string>("Hello from nsh-nfc Studio");
  const textLang = signal<string>("en");
  const textEncoding = signal<TextEncoding>("utf8");

  const spUri = signal<string>("https://www.example.org/poster");
  const spTitle = signal<string>("Launch NFC Guide");
  const spLang = signal<string>("en");
  const spAction = signal<SmartPosterAction>("doAction");
  const spMime = signal<string>("text/html");

  const aarPackage = signal<string>("dev.nsh.nfc.studio");
  const mimeType = signal<string>("application/json");
  const mimeBody = signal<string>('{"app":"nsh-nfc","tag":"ready"}');

  // ── Wi-Fi & Bluetooth OOB State ────────────────────────────────────────────────────────────
  const wifiSsid = signal<string>("Studio-NFC-5G");
  const wifiKey = signal<string>("NfcStudio2026!");
  const wifiAuth = signal<WifiAuthType>("wpa3Sae");
  const wifiEnc = signal<WifiEncryptionType>("aes");
  const wifiMac = signal<string>("FF:FF:FF:FF:FF:FF");

  const btMac = signal<string>("01:23:45:67:89:AB");
  const btName = signal<string>("NSH Studio Speaker");
  const btCod = signal<string>("240414");

  // ── ISO 7816-4 APDU & Type 4 State ─────────────────────────────────────────────────────────
  const apduPreset = signal<ApduPresetId>("case4s");
  const respHexInput = signal<string>(PRESET_RESP_OK);
  const ccHexInput = signal<string>(PRESET_CC_WRITABLE);

  // ── ATR & PC/SC State ──────────────────────────────────────────────────────────────────────
  const atrHexInput = signal<string>(PRESET_ATR_MIFARE_1K);

  const isCompact = computed(() => windowSize().width < (platform.desktop ? 720 : 900));

  const activeDraftRecord = computed<
    { ok: true; record: NdefRecord } | { ok: false; error: string }
  >(() => {
    try {
      const mode = composerMode();
      let record: NdefRecord;
      if (mode === "uri") {
        record = Nfc.buildUriRecord(uriInput());
      } else if (mode === "text") {
        record = Nfc.buildTextRecord(textInput(), textLang(), textEncoding());
      } else if (mode === "smartPoster") {
        record = Nfc.buildSmartPosterRecord({
          uri: spUri(),
          titles: [{ text: spTitle(), language: spLang(), encoding: "utf8" }],
          action: spAction(),
          mimeType: spMime().trim().length > 0 ? spMime().trim() : undefined,
        });
      } else if (mode === "aar") {
        record = Nfc.buildAarRecord(aarPackage());
      } else {
        record = Nfc.buildMimeRecord(mimeType(), utf8ToBytes(mimeBody()));
      }
      return { ok: true, record };
    } catch (err) {
      return { ok: false, error: String(err) };
    }
  });

  const composed = computed(() => {
    const draft = activeDraftRecord();
    if (!draft.ok) {
      return { ok: false as const, error: draft.error };
    }
    try {
      const allRecords = [draft.record, ...extraRecords()];
      const ndefBytes = Nfc.encodeNdefMessage(allRecords);
      const tlvBytes = Nfc.encodeType2Tlv(ndefBytes);
      const capacities: Array<{ model: Type2TagModel; label: string; check: TagCapacityCheck }> =
        NTAG_MODELS.map((m) => ({
          model: m.id,
          label: m.label,
          check: Nfc.checkType2Capacity(m.id, ndefBytes.length),
        }));
      const summaries: DecodedRecordSummary[] = Nfc.inspectNdefMessage(ndefBytes);
      return {
        ok: true as const,
        recordCount: allRecords.length,
        ndefBytesLen: ndefBytes.length,
        tlvBytesLen: tlvBytes.length,
        ndefHex: Nfc.toHex(ndefBytes, true),
        tlvHex: Nfc.toHex(tlvBytes, true),
        capacities,
        summaries,
      };
    } catch (err) {
      return { ok: false as const, error: String(err) };
    }
  });

  const wifiResult = computed(() => {
    try {
      const auth = wifiAuth();
      const enc: WifiEncryptionType = auth === "open" ? "none" : wifiEnc();
      const config: WifiConfig = {
        ssid: wifiSsid(),
        authType: auth,
        encryptionType: enc,
        networkKey: auth === "open" ? undefined : wifiKey(),
        macAddress: wifiMac().trim().length > 0 ? wifiMac().trim() : undefined,
        networkIndex: 1,
      };
      const record = Nfc.buildWifiRecord(config);
      const wire = Nfc.encodeNdefMessage([record]);
      const decoded = Nfc.decodeWifiRecord(record);
      const ntag213 = Nfc.checkType2Capacity("ntag213", wire.length);
      return {
        ok: true as const,
        decoded,
        wireLen: wire.length,
        wireHex: Nfc.toHex(wire, true),
        payloadHex: Nfc.toHex(record.payload, true),
        ntag213,
      };
    } catch (err) {
      return { ok: false as const, error: String(err) };
    }
  });

  const btResult = computed(() => {
    try {
      const input: BluetoothOobRecord = {
        macAddress: btMac(),
        deviceName: btName().trim().length > 0 ? btName().trim() : undefined,
        classOfDevice: btCod().trim().length > 0 ? btCod().trim() : undefined,
      };
      const record = Nfc.buildBluetoothOobRecord(input);
      const wire = Nfc.encodeNdefMessage([record]);
      const decoded = Nfc.decodeBluetoothOobRecord(record);
      return {
        ok: true as const,
        decoded,
        wireLen: wire.length,
        wireHex: Nfc.toHex(wire, true),
      };
    } catch (err) {
      return { ok: false as const, error: String(err) };
    }
  });

  const activeApdu = computed(() => {
    try {
      const preset = presetCommandApdu(apduPreset());
      const wire = Nfc.encodeCommandApdu(preset.command);
      const parsed = Nfc.parseCommandApdu(wire);
      return {
        ok: true as const,
        title: preset.title,
        caseLabel: inferApduCase(parsed),
        wireLen: wire.length,
        wireHex: Nfc.toHex(wire, true),
        parsed,
      };
    } catch (err) {
      return { ok: false as const, error: String(err) };
    }
  });

  const type4Vectors = computed(() => {
    const selAid = Nfc.selectNdefApplication();
    const selCc = Nfc.selectFile(0xe103);
    const readCc = Nfc.readBinary(0, 15);
    return [
      {
        label: "SELECT NDEF AID (D2760000850101)",
        hex: Nfc.toHex(Nfc.encodeCommandApdu(selAid), true),
      },
      {
        label: "SELECT CC File (E103)",
        hex: Nfc.toHex(Nfc.encodeCommandApdu(selCc), true),
      },
      {
        label: "READ BINARY CC (15 B)",
        hex: Nfc.toHex(Nfc.encodeCommandApdu(readCc), true),
      },
    ];
  });

  const parsedResponse = computed<
    { ok: true; resp: ResponseApdu } | { ok: false; error: string }
  >(() => {
    try {
      return { ok: true, resp: Nfc.parseResponseApduHex(respHexInput()) };
    } catch (err) {
      return { ok: false, error: String(err) };
    }
  });

  const parsedCc = computed<
    { ok: true; cc: CapabilityContainer } | { ok: false; error: string }
  >(() => {
    try {
      return { ok: true, cc: Nfc.parseCapabilityContainerHex(ccHexInput()) };
    } catch (err) {
      return { ok: false, error: String(err) };
    }
  });

  const parsedAtr = computed<{ ok: true; atr: ParsedAtr } | { ok: false; error: string }>(() => {
    try {
      return { ok: true, atr: Nfc.parseAtrHex(atrHexInput()) };
    } catch (err) {
      return { ok: false, error: String(err) };
    }
  });

  const appendCurrentRecord = () => {
    const draft = activeDraftRecord();
    if (!draft.ok) return;
    extraRecords.set([...extraRecords(), draft.record]);
  };

  const reprobePcsc = () => {
    pcscProbe.set(Nfc.probePcsc());
  };

  const selectWifiSecurity = (auth: WifiAuthType) => {
    wifiAuth.set(auth);
    if (auth === "open") {
      wifiEnc.set("none");
    } else if (auth === "wpaPersonal") {
      wifiEnc.set("tkip");
    } else {
      wifiEnc.set("aes");
    }
  };

  const tabs = (): Array<{ id: TabId; label: string; count?: string }> => {
    const c = composed();
    const p = pcscProbe();
    return [
      { id: "composer", label: "NDEF Composer", count: c.ok ? `${c.recordCount} rec` : "ERR" },
      { id: "wifi_oob", label: "Wi-Fi & OOB Tags", count: wifiSecurityBadge(wifiAuth()).label },
      { id: "apdu_type4", label: "ISO 7816-4 & Type 4", count: activeApdu().ok ? activeApdu().caseLabel : "APDU" },
      {
        id: "atr_pcsc",
        label: "ATR & PC/SC Reader",
        count: p.available ? `${p.readerCount} rdr` : "OFFLINE",
      },
    ];
  };

  const renderKpiStrip = () => {
    const c = composed();
    const p = pcscProbe();
    const fitCount = c.ok ? c.capacities.filter((x) => x.check.fits).length : 0;
    const fitBadge = !c.ok
      ? "INVALID"
      : fitCount === 3
        ? "ALL FIT"
        : fitCount === 2
          ? "215 / 216"
          : fitCount === 1
            ? "216 ONLY"
            : "OVERFLOW";
    const fitTone: BadgeTone = !c.ok
      ? "danger"
      : fitCount === 3
        ? "good"
        : fitCount > 0
          ? "warn"
          : "danger";
    const ntag213Pct = c.ok ? c.capacities[0]?.check.utilizationPercent ?? 0 : 0;

    return (
      <View class="flex-row flex-wrap gap-3">
        <KpiCard
          title="NDEF Records"
          value={c.ok ? `${c.recordCount}` : "Error"}
          subtitle={
            c.ok
              ? c.summaries[0]?.summary ?? "NDEF 1.0 message"
              : "Check active record fields"
          }
          badge={composerMode().toUpperCase()}
          badgeTone="accent"
        />
        <KpiCard
          title="Payload Bytes"
          value={c.ok ? `${c.ndefBytesLen} B` : "--"}
          subtitle={c.ok ? `Type 2 TLV framed: ${c.tlvBytesLen} B` : "Wire framing unavailable"}
          badge="NDEF 1.0"
          badgeTone="neutral"
        />
        <KpiCard
          title="NTAG213 / 215 / 216 Fit"
          value={c.ok ? `${fitCount} / 3 Models` : "Error"}
          subtitle={
            c.ok
              ? `NTAG213 ${c.capacities[0]?.check.tlvTotalBytes}/${c.capacities[0]?.check.userMemoryBytes} B`
              : "Capacity check paused"
          }
          badge={fitBadge}
          badgeTone={fitTone}
          meterPercent={c.ok ? ntag213Pct : undefined}
        />
        <KpiCard
          title="PC/SC Probe Status"
          value={p.available ? `${p.readerCount} Reader(s)` : "Offline"}
          subtitle={
            p.available
              ? `${p.platform} · ${p.libraryPath ?? "pcsc"}`
              : `${p.platform} · ${p.errorCode ?? "ERR_PCSC_UNAVAILABLE"}`
          }
          badge={p.available ? "READY" : "UNAVAILABLE"}
          badgeTone={p.available ? "good" : "warn"}
        />
      </View>
    );
  };

  const renderComposerTab = () => {
    const c = composed();
    return (
      <View class="gap-4">
        <SectionCard
          title="NDEF Record Builder"
          subtitle="Compose NFC Forum URI, Text, Smart Poster, Android App (AAR), or MIME Media records"
          badge={composerMode()}
          badgeTone="accent"
        >
          <View class="flex-row flex-wrap gap-2">
            {(
              [
                ["uri", "URI"],
                ["text", "Text"],
                ["smartPoster", "SmartPoster"],
                ["aar", "AAR"],
                ["mime", "MIME"],
              ] as Array<[ComposerMode, string]>
            ).map(([mode, label]) => (
              <PillButton
                label={label}
                active={composerMode() === mode}
                onPress={() => composerMode.set(mode)}
              />
            ))}
          </View>

          {composerMode() === "uri" ? (
            <View class="gap-1.5 pt-1">
              <Text class="text-xs font-medium text-foreground">Target URI (RTD-U 36 prefixes)</Text>
              <Input
                testID="uri-input"
                value={uriInput()}
                onChange={({ value }) => uriInput.set(value)}
                class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
              />
            </View>
          ) : null}

          {composerMode() === "text" ? (
            <View class="gap-2 pt-1">
              <View class="gap-1">
                <Text class="text-xs font-medium text-foreground">Text Body</Text>
                <Input
                  testID="text-body-input"
                  value={textInput()}
                  onChange={({ value }) => textInput.set(value)}
                  class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
                />
              </View>
              <View class="flex-row flex-wrap items-center gap-3">
                <View class="flex-1 min-w-[140px] gap-1">
                  <Text class="text-xs font-medium text-foreground">IANA Language Code</Text>
                  <Input
                    testID="text-lang-input"
                    value={textLang()}
                    onChange={({ value }) => textLang.set(value)}
                    class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
                  />
                </View>
                <View class="gap-1">
                  <Text class="text-xs font-medium text-foreground">Encoding</Text>
                  <View class="flex-row gap-1.5">
                    <PillButton
                      label="UTF-8"
                      active={textEncoding() === "utf8"}
                      onPress={() => textEncoding.set("utf8")}
                    />
                    <PillButton
                      label="UTF-16"
                      active={textEncoding() === "utf16"}
                      onPress={() => textEncoding.set("utf16")}
                    />
                  </View>
                </View>
              </View>
            </View>
          ) : null}

          {composerMode() === "smartPoster" ? (
            <View class="gap-2 pt-1">
              <View class="gap-1">
                <Text class="text-xs font-medium text-foreground">Smart Poster Target URI</Text>
                <Input
                  testID="sp-uri-input"
                  value={spUri()}
                  onChange={({ value }) => spUri.set(value)}
                  class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
                />
              </View>
              <View class="flex-row flex-wrap gap-2">
                <View class="flex-1 min-w-[180px] gap-1">
                  <Text class="text-xs font-medium text-foreground">Localized Title</Text>
                  <Input
                    testID="sp-title-input"
                    value={spTitle()}
                    onChange={({ value }) => spTitle.set(value)}
                    class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
                  />
                </View>
                <View class="w-24 gap-1">
                  <Text class="text-xs font-medium text-foreground">Lang</Text>
                  <Input
                    value={spLang()}
                    onChange={({ value }) => spLang.set(value)}
                    class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
                  />
                </View>
                <View class="flex-1 min-w-[140px] gap-1">
                  <Text class="text-xs font-medium text-foreground">Target MIME Type</Text>
                  <Input
                    value={spMime()}
                    onChange={({ value }) => spMime.set(value)}
                    class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
                  />
                </View>
              </View>
              <View class="flex-row flex-wrap gap-1.5">
                {(
                  [
                    ["doAction", "Do Action"],
                    ["saveForLater", "Save For Later"],
                    ["openForEditing", "Open For Editing"],
                  ] as Array<[SmartPosterAction, string]>
                ).map(([act, label]) => (
                  <PillButton
                    label={label}
                    active={spAction() === act}
                    onPress={() => spAction.set(act)}
                  />
                ))}
              </View>
            </View>
          ) : null}

          {composerMode() === "aar" ? (
            <View class="gap-1.5 pt-1">
              <Text class="text-xs font-medium text-foreground">
                Android Application Package (android.com:pkg)
              </Text>
              <Input
                testID="aar-pkg-input"
                value={aarPackage()}
                onChange={({ value }) => aarPackage.set(value)}
                class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
              />
            </View>
          ) : null}

          {composerMode() === "mime" ? (
            <View class="gap-2 pt-1">
              <View class="gap-1">
                <Text class="text-xs font-medium text-foreground">MIME Media Type</Text>
                <Input
                  testID="mime-type-input"
                  value={mimeType()}
                  onChange={({ value }) => mimeType.set(value)}
                  class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
                />
              </View>
              <View class="gap-1">
                <Text class="text-xs font-medium text-foreground">UTF-8 Payload</Text>
                <Input
                  testID="mime-body-input"
                  value={mimeBody()}
                  onChange={({ value }) => mimeBody.set(value)}
                  class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
                />
              </View>
            </View>
          ) : null}

          <View class="flex-row flex-wrap items-center gap-2 pt-1">
            <PillButton label="Append Record to Message" onPress={appendCurrentRecord} />
            {extraRecords().length > 0 ? (
              <PillButton
                label={`Clear Extra (${extraRecords().length})`}
                onPress={() => extraRecords.set([])}
              />
            ) : null}
          </View>
        </SectionCard>

        {c.ok ? (
          <View class="flex-row flex-wrap gap-3">
            <View class="min-w-[280px] flex-1">
              <SectionCard
                title="NTAG213 / NTAG215 / NTAG216 Capacity"
                subtitle="Type 2 Tag TLV memory utilization (0x03 + length + NDEF + 0xFE)"
                badge={`${c.tlvBytesLen} B TLV`}
                badgeTone="accent"
              >
                {c.capacities.map((entry) => (
                  <View class="rounded-lg border border-border/60 bg-secondary/30 p-3 gap-2">
                    <View class="flex-row items-center justify-between gap-2">
                      <Text class="text-xs font-semibold text-foreground">{entry.label}</Text>
                      <Badge
                        label={entry.check.fits ? "FITS" : "OVERFLOW"}
                        tone={entry.check.fits ? "good" : "danger"}
                      />
                    </View>
                    <MeterBar
                      percent={entry.check.utilizationPercent}
                      tone={entry.check.fits ? undefined : "danger"}
                      label={`${entry.check.remainingBytes >= 0 ? `${entry.check.remainingBytes} B free` : `${-entry.check.remainingBytes} B over`}`}
                      valueLabel={`${entry.check.tlvTotalBytes} / ${entry.check.userMemoryBytes} B (${entry.check.utilizationPercent}%)`}
                    />
                  </View>
                ))}
              </SectionCard>
            </View>

            <View class="min-w-[280px] flex-1">
              <SectionCard
                title="NDEF Wire Hex & Decoded Records"
                subtitle={`Round-trip verified (${c.recordCount} record(s), ${c.ndefBytesLen} B NDEF)`}
                badge="VERIFIED"
                badgeTone="good"
              >
                {c.summaries.map((item, idx) => (
                  <View class="rounded-lg border border-border/60 bg-secondary/30 p-2.5 gap-1">
                    <View class="flex-row items-center justify-between gap-2">
                      <Text class="text-xs font-semibold text-foreground">{item.summary}</Text>
                      <Badge label={`#${idx + 1} ${item.kind}`} tone="accent" />
                    </View>
                    <Text class="text-[11px] text-muted-foreground">
                      {`TNF: ${item.tnf} · Type: ${item.typeName || "(empty)"} · Payload: ${item.payloadLen} B`}
                    </Text>
                  </View>
                ))}
                <View class="rounded-lg border border-border bg-secondary/40 p-2.5 gap-1">
                  <Text class="text-[11px] font-semibold text-muted-foreground">
                    {`NDEF Wire (${c.ndefBytesLen} B)`}
                  </Text>
                  <Text class="text-[11px] font-mono text-foreground">
                    {formatHexPreview(c.ndefHex, 180)}
                  </Text>
                </View>
                <View class="rounded-lg border border-border bg-secondary/40 p-2.5 gap-1">
                  <Text class="text-[11px] font-semibold text-muted-foreground">
                    {`Type 2 TLV (${c.tlvBytesLen} B)`}
                  </Text>
                  <Text class="text-[11px] font-mono text-foreground">
                    {formatHexPreview(c.tlvHex, 180)}
                  </Text>
                </View>
              </SectionCard>
            </View>
          </View>
        ) : (
          <EmptyState message={`NDEF composition error: ${c.error}`} />
        )}
      </View>
    );
  };

  const renderWifiOobTab = () => {
    const w = wifiResult();
    const b = btResult();
    const secBadge = wifiSecurityBadge(wifiAuth());

    return (
      <View class="gap-4">
        <SectionCard
          title="Tap-to-Join Wi-Fi Simple Configuration (application/vnd.wfa.wsc)"
          subtitle="WSC Credential TLV (0x100E) builder and round-trip decoder"
          badge={secBadge.label}
          badgeTone={secBadge.tone}
        >
          <View class="flex-row flex-wrap gap-2">
            {(
              [
                ["wpa3Sae", "WPA3-SAE", "good"],
                ["wpa2Personal", "WPA2", "accent"],
                ["wpaPersonal", "WPA", "warn"],
                ["open", "Open", "danger"],
              ] as Array<[WifiAuthType, string, BadgeTone]>
            ).map(([auth, label, tone]) => (
              <PillButton
                label={label}
                active={wifiAuth() === auth}
                tone={tone}
                onPress={() => selectWifiSecurity(auth)}
              />
            ))}
          </View>

          <View class="flex-row flex-wrap gap-2 pt-1">
            <View class="flex-1 min-w-[180px] gap-1">
              <Text class="text-xs font-medium text-foreground">Network SSID (1..=32 bytes)</Text>
              <Input
                testID="wifi-ssid-input"
                value={wifiSsid()}
                onChange={({ value }) => wifiSsid.set(value)}
                class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
              />
            </View>
            {wifiAuth() !== "open" ? (
              <View class="flex-1 min-w-[180px] gap-1">
                <Text class="text-xs font-medium text-foreground">Passphrase / PSK</Text>
                <Input
                  testID="wifi-key-input"
                  value={wifiKey()}
                  onChange={({ value }) => wifiKey.set(value)}
                  class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
                />
              </View>
            ) : null}
            <View class="w-44 gap-1">
              <Text class="text-xs font-medium text-foreground">MAC Address</Text>
              <Input
                value={wifiMac()}
                onChange={({ value }) => wifiMac.set(value)}
                class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
              />
            </View>
          </View>

          {w.ok ? (
            <View class="gap-2 pt-1">
              <KeyValueRow label="Decoded SSID" value={w.decoded.ssid} />
              <KeyValueRow
                label="Security & Cipher"
                value={`${w.decoded.authType} / ${w.decoded.encryptionType.toUpperCase()}`}
              />
              <KeyValueRow
                label="MAC / Network Index"
                value={`${w.decoded.macAddress ?? "FF:FF:FF:FF:FF:FF"} · #${w.decoded.networkIndex ?? 1}`}
              />
              <MeterBar
                percent={w.ntag213.utilizationPercent}
                label="NTAG213 Fit"
                valueLabel={`${w.ntag213.tlvTotalBytes} / ${w.ntag213.userMemoryBytes} B (${w.ntag213.fits ? "FITS" : "OVERFLOW"})`}
              />
              <View class="rounded-lg border border-border bg-secondary/40 p-2.5 gap-1">
                <Text class="text-[11px] font-semibold text-muted-foreground">
                  {`WSC NDEF Wire (${w.wireLen} B)`}
                </Text>
                <Text class="text-[11px] font-mono text-foreground">
                  {formatHexPreview(w.wireHex, 200)}
                </Text>
              </View>
            </View>
          ) : (
            <EmptyState message={`Wi-Fi WSC error: ${w.error}`} />
          )}
        </SectionCard>

        <SectionCard
          title="Bluetooth Out-Of-Band Handover (application/vnd.bluetooth.ep.oob)"
          subtitle="Little-endian BD_ADDR + EIR Device Name (0x09) + Class of Device (0x0D)"
          badge="BT OOB"
          badgeTone="accent"
        >
          <View class="flex-row flex-wrap gap-2">
            <View class="w-44 gap-1">
              <Text class="text-xs font-medium text-foreground">BD_ADDR (MAC)</Text>
              <Input
                testID="bt-mac-input"
                value={btMac()}
                onChange={({ value }) => btMac.set(value)}
                class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
              />
            </View>
            <View class="flex-1 min-w-[180px] gap-1">
              <Text class="text-xs font-medium text-foreground">Local Device Name</Text>
              <Input
                testID="bt-name-input"
                value={btName()}
                onChange={({ value }) => btName.set(value)}
                class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
              />
            </View>
            <View class="w-32 gap-1">
              <Text class="text-xs font-medium text-foreground">Class of Device</Text>
              <Input
                value={btCod()}
                onChange={({ value }) => btCod.set(value)}
                class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
              />
            </View>
          </View>

          {b.ok ? (
            <View class="gap-2 pt-1">
              <KeyValueRow label="Decoded BD_ADDR" value={b.decoded.macAddress} />
              <KeyValueRow label="Device Name" value={b.decoded.deviceName ?? "N/A"} />
              <KeyValueRow label="Class of Device (CoD)" value={b.decoded.classOfDevice ?? "N/A"} />
              <View class="rounded-lg border border-border bg-secondary/40 p-2.5 gap-1">
                <Text class="text-[11px] font-semibold text-muted-foreground">
                  {`Bluetooth OOB NDEF Wire (${b.wireLen} B)`}
                </Text>
                <Text class="text-[11px] font-mono text-foreground">
                  {formatHexPreview(b.wireHex, 200)}
                </Text>
              </View>
            </View>
          ) : (
            <EmptyState message={`Bluetooth OOB error: ${b.error}`} />
          )}
        </SectionCard>
      </View>
    );
  };

  const renderApduType4Tab = () => {
    const cmd = activeApdu();
    const resp = parsedResponse();
    const cc = parsedCc();

    return (
      <View class="gap-4">
        <SectionCard
          title="ISO/IEC 7816-4 Command APDU Builder (Case 1–4S/E)"
          subtitle="Wire encoder & parser across short and extended Lc/Le framing"
          badge={cmd.ok ? cmd.caseLabel : "ERROR"}
          badgeTone={cmd.ok ? "accent" : "danger"}
        >
          <View class="flex-row flex-wrap gap-1.5">
            {(
              [
                ["case1", "Case 1"],
                ["case2s", "Case 2S"],
                ["case2e", "Case 2E"],
                ["case3s", "Case 3S"],
                ["case3e", "Case 3E"],
                ["case4s", "Case 4S"],
                ["case4e", "Case 4E"],
              ] as Array<[ApduPresetId, string]>
            ).map(([id, label]) => (
              <PillButton
                label={label}
                active={apduPreset() === id}
                onPress={() => apduPreset.set(id)}
              />
            ))}
          </View>

          {cmd.ok ? (
            <View class="gap-2 pt-1">
              <KeyValueRow label="Preset" value={cmd.title} />
              <KeyValueRow
                label="Header (CLA INS P1 P2)"
                value={`${cmd.parsed.cla.toString(16).toUpperCase().padStart(2, "0")} ${cmd.parsed.ins.toString(16).toUpperCase().padStart(2, "0")} ${cmd.parsed.p1.toString(16).toUpperCase().padStart(2, "0")} ${cmd.parsed.p2.toString(16).toUpperCase().padStart(2, "0")}`}
              />
              <KeyValueRow
                label="Command Data (Lc) / Expected (Le)"
                value={`${cmd.parsed.data.length} B / ${cmd.parsed.le !== undefined && cmd.parsed.le !== null ? `${cmd.parsed.le} B` : "None"}`}
              />
              <View class="rounded-lg border border-border bg-secondary/40 p-2.5 gap-1">
                <Text class="text-[11px] font-semibold text-muted-foreground">
                  {`Encoded Wire APDU (${cmd.wireLen} B)`}
                </Text>
                <Text class="text-[11px] font-mono text-foreground">
                  {formatHexPreview(cmd.wireHex, 180)}
                </Text>
              </View>
            </View>
          ) : (
            <EmptyState message={`APDU build error: ${cmd.error}`} />
          )}
        </SectionCard>

        <View class="flex-row flex-wrap gap-3">
          <View class="min-w-[280px] flex-1">
            <SectionCard
              title="Response APDU & SW1/SW2 Semantic Inspector"
              subtitle="Decode card response payload and ISO/IEC 7816-4 status word"
              badge={resp.ok ? swLabel(resp.resp) : "INVALID"}
              badgeTone={resp.ok ? swTone(resp.resp) : "danger"}
            >
              <View class="flex-row flex-wrap gap-1.5">
                <PillButton label="9000 OK" tone="good" active={respHexInput() === PRESET_RESP_OK} onPress={() => respHexInput.set(PRESET_RESP_OK)} />
                <PillButton label="6110 More" tone="warn" active={respHexInput() === PRESET_RESP_MORE} onPress={() => respHexInput.set(PRESET_RESP_MORE)} />
                <PillButton label="6A82 Not Found" tone="danger" active={respHexInput() === PRESET_RESP_NOT_FOUND} onPress={() => respHexInput.set(PRESET_RESP_NOT_FOUND)} />
                <PillButton label="6982 Denied" tone="danger" active={respHexInput() === PRESET_RESP_SECURITY} onPress={() => respHexInput.set(PRESET_RESP_SECURITY)} />
                <PillButton label="6C0F Wrong Le" tone="warn" active={respHexInput() === PRESET_RESP_WRONG_LE} onPress={() => respHexInput.set(PRESET_RESP_WRONG_LE)} />
              </View>
              <Input
                testID="resp-hex-input"
                value={respHexInput()}
                onChange={({ value }) => respHexInput.set(value)}
                class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
              />
              {resp.ok ? (
                <View class="gap-1">
                  <KeyValueRow label="Status Word" value={`${resp.resp.statusHex} (${resp.resp.isSuccess ? "Success" : "Non-9000"})`} />
                  <KeyValueRow label="Meaning" value={resp.resp.statusDescription} />
                  <KeyValueRow
                    label="Response Data"
                    value={resp.resp.data.length > 0 ? `${resp.resp.data.length} B · ${Nfc.toHex(resp.resp.data, true)}` : "Empty (0 B)"}
                  />
                </View>
              ) : (
                <EmptyState message={resp.error} />
              )}
            </SectionCard>
          </View>

          <View class="min-w-[280px] flex-1">
            <SectionCard
              title="Type 4 Tag Capability Container (E103)"
              subtitle="Parse CCLEN, Mapping Version, MLe/MLc, NDEF File ID, and access policies"
              badge={cc.ok ? `v${cc.cc.mappingVersion}` : "INVALID"}
              badgeTone={cc.ok ? (cc.cc.isWriteAllowed ? "good" : "warn") : "danger"}
            >
              <View class="flex-row flex-wrap gap-1.5">
                <PillButton
                  label="Writable 255B"
                  active={ccHexInput() === PRESET_CC_WRITABLE}
                  onPress={() => ccHexInput.set(PRESET_CC_WRITABLE)}
                />
                <PillButton
                  label="Read-Only 1024B"
                  active={ccHexInput() === PRESET_CC_READONLY}
                  onPress={() => ccHexInput.set(PRESET_CC_READONLY)}
                />
              </View>
              <Input
                testID="cc-hex-input"
                value={ccHexInput()}
                onChange={({ value }) => ccHexInput.set(value)}
                class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
              />
              {cc.ok ? (
                <View class="gap-1">
                  <KeyValueRow label="NDEF File ID" value={`0x${cc.cc.ndefFileIdHex} (Max ${cc.cc.maxNdefSize} B)`} />
                  <KeyValueRow label="MLe (Max Read) / MLc (Max Write)" value={`${cc.cc.mle} B / ${cc.cc.mlc} B`} />
                  <KeyValueRow
                    label="Read / Write Access"
                    value={`${cc.cc.readAccessLabel} / ${cc.cc.writeAccessLabel}`}
                  />
                </View>
              ) : (
                <EmptyState message={cc.error} />
              )}
            </SectionCard>
          </View>
        </View>

        <SectionCard
          title="NFC Forum Type 4 Tag Standard APDU Sequence"
          subtitle="Canonical SELECT NDEF AID -> SELECT CC (E103) -> READ BINARY CC commands"
          badge="3 APDUs"
        >
          {type4Vectors().map((vec) => (
            <KeyValueRow label={vec.label} value={vec.hex} />
          ))}
        </SectionCard>
      </View>
    );
  };

  const renderAtrPcscTab = () => {
    const atr = parsedAtr();
    const probe = pcscProbe();

    return (
      <View class="gap-4">
        <SectionCard
          title="Contactless Smart-Card ATR Decoder (ISO/IEC 7816-3)"
          subtitle="PC/SC Part 3 contactless card identification (MIFARE, NTAG, DESFire, FeliCa, ISO 14443-4)"
          badge={
            atr.ok
              ? atr.atr.tckValid === true
                ? "TCK VALID"
                : atr.atr.tckValid === false
                  ? "TCK INVALID"
                  : "NO TCK"
              : "MALFORMED"
          }
          badgeTone={
            atr.ok
              ? atr.atr.tckValid === false
                ? "danger"
                : "good"
              : "danger"
          }
        >
          <View class="flex-row flex-wrap gap-1.5">
            <PillButton label="MIFARE 1K" active={atrHexInput() === PRESET_ATR_MIFARE_1K} onPress={() => atrHexInput.set(PRESET_ATR_MIFARE_1K)} />
            <PillButton label="NTAG / Ultralight" active={atrHexInput() === PRESET_ATR_NTAG} onPress={() => atrHexInput.set(PRESET_ATR_NTAG)} />
            <PillButton label="DESFire" active={atrHexInput() === PRESET_ATR_DESFIRE} onPress={() => atrHexInput.set(PRESET_ATR_DESFIRE)} />
            <PillButton label="FeliCa 212K" active={atrHexInput() === PRESET_ATR_FELICA} onPress={() => atrHexInput.set(PRESET_ATR_FELICA)} />
          </View>
          <Input
            testID="atr-hex-input"
            value={atrHexInput()}
            onChange={({ value }) => atrHexInput.set(value)}
            class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
          />
          {atr.ok ? (
            <View class="gap-1">
              <KeyValueRow label="Identified Card" value={atr.atr.cardName ?? "Generic ISO 7816 Card"} />
              <KeyValueRow label="Standard" value={atr.atr.cardStandard ?? "ISO/IEC 7816-3"} />
              <KeyValueRow
                label="Convention & Protocols"
                value={`${atr.atr.convention} (TS=0x${atr.atr.ts.toString(16).toUpperCase()}) · ${atr.atr.protocolNames.join(", ")}`}
              />
              <KeyValueRow
                label={`Historical Bytes (${atr.atr.historicalCount} B)`}
                value={atr.atr.historicalHex || "None"}
              />
              <KeyValueRow
                label="TCK Checksum"
                value={
                  atr.atr.tck !== undefined && atr.atr.tck !== null
                    ? `0x${atr.atr.tck.toString(16).toUpperCase().padStart(2, "0")} (${atr.atr.tckValid ? "Valid" : "Mismatch"})`
                    : "Not present (T=0 only)"
                }
              />
            </View>
          ) : (
            <EmptyState message={atr.error} />
          )}
        </SectionCard>

        <View class="flex-row flex-wrap gap-3">
          <View class="min-w-[280px] flex-1">
            <SectionCard
              title="Live Host PC/SC Reader Probe"
              subtitle="Zero-link dynamic libpcsclite / PCSC.framework / winscard.dll runtime bridge"
              badge={probe.available ? "AVAILABLE" : "OFFLINE"}
              badgeTone={probe.available ? "good" : "warn"}
            >
              <KeyValueRow label="Host OS" value={probe.platform} />
              <KeyValueRow label="Loaded Library" value={probe.libraryPath ?? "Not found"} />
              <KeyValueRow label="Daemon Running" value={probe.daemonRunning ? "Yes" : "No"} />
              <KeyValueRow label="Discovered Readers" value={`${probe.readerCount}`} />
              {probe.readers.length > 0 ? (
                <View class="flex-row flex-wrap gap-1.5 pt-1">
                  {probe.readers.map((reader) => (
                    <Badge label={reader} tone="accent" />
                  ))}
                </View>
              ) : (
                <EmptyState
                  message={
                    probe.available
                      ? "PC/SC daemon is running with 0 attached smart-card readers."
                      : `${probe.errorCode ?? "ERR_PCSC_UNAVAILABLE"}: ${probe.errorMessage ?? "PC/SC runtime unavailable"}`
                  }
                />
              )}
              <View class="flex-row pt-1">
                <PillButton label="Re-probe PC/SC" onPress={reprobePcsc} />
              </View>
            </SectionCard>
          </View>

          <View class="min-w-[280px] flex-1">
            <SectionCard
              title="iOS & Android Mobile NFC Contracts"
              subtitle="Platform entitlements, permissions, and reader frameworks"
              badge={`${mobileContracts.length} Platforms`}
              badgeTone="accent"
            >
              {mobileContracts.map((contract) => (
                <View class="rounded-lg border border-border/60 bg-secondary/30 p-3 gap-1.5">
                  <View class="flex-row items-center justify-between gap-2">
                    <Text class="text-xs font-semibold text-foreground">
                      {`${contract.platform.toUpperCase()} · ${contract.framework}`}
                    </Text>
                    <Badge
                      label={contract.supportsIso7816Apdu ? "NDEF + ISO 7816" : "NDEF"}
                      tone="good"
                    />
                  </View>
                  <Text class="text-[11px] text-muted-foreground">
                    {`Permissions: ${contract.requiredPermissions.join(", ")}`}
                  </Text>
                  <Text class="text-[11px] text-muted-foreground">
                    {`Technologies: ${contract.supportedTagTechnologies.slice(0, 4).join(", ")}`}
                  </Text>
                </View>
              ))}
            </SectionCard>
          </View>
        </View>
      </View>
    );
  };

  const renderContent = () => {
    switch (activeTab()) {
      case "composer":
        return renderComposerTab();
      case "wifi_oob":
        return renderWifiOobTab();
      case "apdu_type4":
        return renderApduType4Tab();
      case "atr_pcsc":
        return renderAtrPcscTab();
    }
  };

  return (
    <View class="flex-1 bg-background">
      <View class="border-b border-border bg-card px-5 py-3.5 gap-3">
        <View class="flex-row flex-wrap items-center justify-between gap-2">
          <View class="gap-0.5 flex-1 min-w-[200px]">
            <Text class="text-lg font-semibold text-foreground">NFC Studio</Text>
            <Text class="text-xs text-muted-foreground">
              Pure-Rust NDEF 1.0 Codec · Wi-Fi WSC & BT OOB · ISO/IEC 7816-4 APDU & Type 4 · Dynamic PC/SC
            </Text>
          </View>
          <View class="flex-row flex-wrap items-center gap-1.5">
            <Badge label={`host: ${platform.os}`} tone="accent" />
            <Badge
              label={pcscProbe().available ? `PC/SC Ready (${pcscProbe().readerCount})` : "PC/SC Offline"}
              tone={pcscProbe().available ? "good" : "warn"}
            />
          </View>
        </View>
        {renderKpiStrip()}
      </View>

      {isCompact() ? (
        <View class="flex-1">
          <View class="border-b border-border bg-card/60 px-4 py-2">
            <View class="flex-row flex-wrap gap-1.5">
              {tabs().map((tab) => (
                <NavItem
                  label={tab.label}
                  count={tab.count}
                  active={activeTab() === tab.id}
                  compact
                  onPress={() => activeTab.set(tab.id)}
                />
              ))}
            </View>
          </View>
          <Scroll class="flex-1">
            <View class="p-4 pb-[env(safe-area-inset-bottom)]">{renderContent()}</View>
          </Scroll>
        </View>
      ) : (
        <View class="flex-1 flex-row">
          <View class="w-56 border-r border-border bg-card/50 p-3 gap-1.5">
            <Text class="px-2 pb-1 text-[11px] font-semibold text-muted-foreground">WORKBENCH</Text>
            {tabs().map((tab) => (
              <NavItem
                label={tab.label}
                count={tab.count}
                active={activeTab() === tab.id}
                compact={false}
                onPress={() => activeTab.set(tab.id)}
              />
            ))}
          </View>
          <Scroll class="flex-1">
            <View class="p-5">{renderContent()}</View>
          </Scroll>
        </View>
      )}
    </View>
  );
}

mount(() => (
  <Window id="main" title="nsh-nfc Studio" width={1080} height={740}>
    {App}
  </Window>
));
