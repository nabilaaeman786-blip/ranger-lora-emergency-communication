/*
  RANGER MULTINODE LORA FIELD COMMUNICATION SYSTEM
  Based on the user's original LoRa terminal code.

  === CHANGELOG (this revision) ===
  FIXED:
   1. sendEncryptedFragment() referenced an undefined `gpsValid` variable
      (compile error). Now takes an explicit `gpsFixValid` parameter.
   2. RX reassembly was a single global buffer -> cross-talk when two
      senders fragment at once. Replaced with a small pool of slots
      (MAX_RX_SLOTS), keyed by sender/msgId/fragCount, LRU-evicted.
   3. Group sends silently stopped forwarding to remaining recipients
      if one recipient's transfer failed. Failure now records the
      result and continues to the next recipient; a summary is logged
      and a distinct beep sounds if any recipient failed.
   4. Node table (positions/battery/SOS of other nodes) was lost on
      every reboot. It is now persisted to flash (like the inbox) and
      saved periodically.
   5. Node table had a hard cap (MAX_NODES) with no eviction, so it
      could permanently fill up. It now evicts the least-recently-seen
      node when full.
   6. Sending a message while "send location" mode was selected could
      silently drop the typed text with no feedback. It now plays a
      distinct notification beep and logs a note; the message stays in
      the buffer so it isn't lost, only deferred.
   7. No protection against a captured packet being replayed later.
      Added a short-term (10 min) cache of recently-seen (sender, nonce)
      pairs; exact repeats are rejected.
   8. Broadcast messages had no delivery ACK and no retry at all if a
      fragment was dropped over the air. Broadcast *text* messages are
      now automatically re-sent a couple of extra times a few seconds
      apart to improve odds of full delivery (location/SOS/heartbeat
      already had their own repeat behavior via SOS/heartbeat timers).
   9. The keypad was completely frozen during any transmit/ACK-wait.
      Now only the two actions that actually *start* a new transmission
      (quick GPS-to-base, and confirming a destination send) are
      blocked while busy; everything else (typing, navigating menus,
      reading the inbox) still works.
  10. SOS button on GPIO34 requires an external pull-up (documented,
      no internal pull-up exists on this pin) -- left as a hardware
      note since it cannot be fixed in software.

  ADDED:
   - Distance + compass bearing between the local node and any other
     node, computed automatically whenever that node's GPS position is
     received (LOCATION / SOS / HEARTBEAT packets), and shown on the
     Node Detail screen and printed to Serial when a LOCATION arrives.

  Hardware/pins intentionally preserved:
    I2C SDA 21, SCL 22
    GPS TX -> GPIO16, GPS RX <- GPIO17
    LoRa SX1278: SCK18 MISO19 MOSI23 CS5 RST14 DIO0 26
    Battery ADC GPIO32: 100k top / 47k bottom
    Buzzer GPIO33
    4x4 keypad: PCF8574 I2C GPIO expander at 0x20
      P0-P3 -> keypad rows (driven, active low)
      P4-P7 -> keypad cols (read, internal quasi-bidirectional pull-up)
      NOTE: this is a DIFFERENT chip/address than the LCD's PCF8574 (0x27).
      Two PCF8574 boards can share the same I2C bus as long as their
      address pins (A0/A1/A2) are set differently. Wire the keypad
      board's A0/A1/A2 all to GND for 0x20.
    OLED SH1106 0x3C
    LCD PCF8574 0x27

  IMPORTANT:
    - Every node must use the same XOR key.
    - XOR obfuscation only: NO authentication/integrity (AES-GCM removed).
    - This is a field-network application layer; it is not a mesh/router.
      Nodes communicate directly with the base/other nodes in radio range.
    - For group messaging, the same encrypted message is transmitted
      separately to each selected node so every recipient can ACK fragments.
    - Broadcast has no delivery ACK because multiple nodes replying at once
      would collide (mitigated for text via automatic repeats, see above).
    - Maximum application message length: 500 characters.
    - Fragment payload is intentionally small for reliable SX1278 packets.
*/

#include <Wire.h>
#include <SPI.h>
#include <LoRa.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SH110X.h>
#include <LiquidCrystal_PCF8574.h>
#include <TinyGPSPlus.h>
#include <Preferences.h>

#include "esp_system.h"

// ============================================================
// PIN CONFIGURATION
// ============================================================

#define I2C_SDA 21
#define I2C_SCL 22

// Keypad now lives behind a PCF8574 I2C GPIO expander instead of 8 direct
// GPIOs. This is a SEPARATE chip from the LCD's PCF8574 -- must be a
// different I2C address. Set the expander board's address jumpers/pins
// (A0/A1/A2) all to GND to get 0x20.
#define KEYPAD_EXPANDER_ADDR 0x20

#define GPS_RX 16
#define GPS_TX 17
#define GPS_BAUD 9600

// ------------------------------------------------------------
// Base station manual position
// ------------------------------------------------------------
// The base unit has no GPS module installed. Since the base is
// stationary (a camp / command post), the practical fix is to enter
// its coordinates once, by hand, rather than leaving every field
// node unable to compute distance/bearing TO the base and the base
// unable to compute distance/bearing to THEM.
//
// Get a lat/lon for the base's actual location (a phone's GPS app,
// a map, or a handheld GPS all work fine for this -- it only needs
// to be taken once) and fill them in below before flashing the base
// unit. Leave BASE_HAS_MANUAL_POSITION as-is; it's turned on
// automatically for the base and has no effect on field nodes.
#define BASE_MANUAL_LAT   0.0   // <-- set to the base's actual latitude
#define BASE_MANUAL_LON   0.0   // <-- set to the base's actual longitude
//
// FIX (bug report #5): 0.0 is a real, valid coordinate (it sits in the
// Gulf of Guinea), so using "lat != 0 || lon != 0" as a stand-in for
// "has the base position been configured?" silently misbehaves for any
// base camp that is genuinely near (0,0). Use an explicit switch instead:
// fill in BASE_MANUAL_LAT/LON above, THEN flip this to true.
#define BASE_HAS_MANUAL_POSITION false   // <-- set to true once BASE_MANUAL_LAT/LON above are real

#define LORA_SCK   18
#define LORA_MISO  19
#define LORA_MOSI  23
#define LORA_CS     5
#define LORA_RST   14
#define LORA_DIO0  26
#define LORA_FREQUENCY 433E6

#define BATTERY_ADC 32
#define BATTERY_TOP_RESISTOR    100000.0f
#define BATTERY_BOTTOM_RESISTOR 47000.0f

#define BUZZER_PIN 33

// GPIO34 is input-only and has NO internal pull-up.
// Use an external ~10k pull-up to 3.3V, button to GND.
#define SOS_BUTTON_PIN 34

// ============================================================
// NODE / NETWORK CONFIGURATION
// ============================================================

uint8_t deviceId = 1;

#define BASE_NODE_ID      254
#define IS_BASE_NODE      true    // This file is the GATEWAY/base build -- keep true here.
                                   // For every FIELD node, flash this same file with this
                                   // one line changed to `false` (and a unique deviceId below).
#define BROADCAST_ID      0xFF
#define PROTOCOL_VERSION  2

#define TYPE_DATA       0x01
#define TYPE_ACK        0x02
#define TYPE_LOCATION   0x03
#define TYPE_SOS        0x04
#define TYPE_HEARTBEAT  0x05
#define TYPE_SOS_CLEAR  0x06

// Added this revision (Phase 3 cleanup): these were referenced throughout
// the file (beginNextFragment(), parseSerialType(), the AI-compose key
// handler, the over-the-air RX validation) but never actually defined,
// which meant the firmware could not compile. They're ordinary text
// message types, fragmented/reassembled exactly like TYPE_DATA -- see
// the FRAGMENT ENCODING / RECEIVE LORA sections below.
#define TYPE_AI_REQUEST  0x07
#define TYPE_AI_RESPONSE 0x08
#define TYPE_STATUS      0x09

#define FLAG_ENCRYPTED  0x01
#define FLAG_LAST       0x02

// Max clear-text application message.
#define MAX_MESSAGE_LEN 500

// Fragment plaintext size. With the nonce,
// packets stay comfortably below the SX1278 payload limit.
#define FRAGMENT_PLAIN_LEN 40
#define MAX_FRAGMENTS ((MAX_MESSAGE_LEN + FRAGMENT_PLAIN_LEN - 1) / FRAGMENT_PLAIN_LEN)

// XOR cipher
#define XOR_KEY_LEN 16
#define NONCE_LEN 12

// CHANGE THIS KEY and put the SAME 16 bytes into every trusted node.
const uint8_t XOR_KEY[XOR_KEY_LEN] = {
  0x31, 0xA7, 0x4C, 0x92,
  0xE1, 0x5B, 0x08, 0xD4,
  0x76, 0x2F, 0xB9, 0x63,
  0x14, 0xC8, 0x55, 0xAE
};

// ============================================================
// FIX / FEATURE CONFIG (added this revision)
// ============================================================

#define MAX_RX_SLOTS               4         // concurrent multi-fragment reassemblies
#define SEEN_CACHE_SIZE            16        // replay-protection nonce cache size
#define REPLAY_WINDOW_MS           600000UL  // 10 minutes
#define BROADCAST_TEXT_REPEATS     2         // extra automatic repeats of a broadcast text message
#define BROADCAST_REPEAT_DELAY_MS  4000UL

// ============================================================
// TIMING
// ============================================================

#define IDLE_TIMEOUT_MS       60000UL
#define MULTITAP_TIME         700UL
#define BATTERY_INTERVAL      1000UL
#define TX_TIMEOUT             3000UL
#define ACK_TIMEOUT            1800UL
#define MAX_RETRIES            3
#define HEARTBEAT_INTERVAL     30000UL
#define SOS_REPEAT_INTERVAL     5000UL

// Fix (bug report #1): SOS_CLEAR is broadcast and unacknowledged, same as
// SOS itself, so a single shot can be lost to interference. Repeat it a
// few times, close together, right when a node cancels its own SOS.
#define SOS_CLEAR_REPEATS          3
#define SOS_CLEAR_REPEAT_DELAY_MS  700UL

#define NODE_STALE_MS         120000UL
#define INBOX_SAVE_DELAY        1000UL
#define NODE_SAVE_INTERVAL     15000UL

// ============================================================
// KEYPAD (PCF8574 I2C GPIO expander, non-blocking)
// ============================================================
//
// The 4x4 matrix used to sit on 8 direct GPIOs, scanned instantly and
// synchronously by the Keypad library every loop() iteration. Now the
// matrix sits behind a PCF8574 I2C expander, so every row-drive/column-read
// is an I2C transaction instead of a digitalWrite()/digitalRead(). I2C
// transactions are not instant (roughly tens to a couple hundred
// microseconds each at 100kHz), so this is written as its own small
// non-blocking state machine rather than a drop-in replacement that just
// calls Wire from inside the old Keypad library:
//
//   - updateKeypadExpander() is called once per loop(), like every other
//     update*() function. It self-throttles with millis() so the I2C bus
//     is only touched roughly every KEYPAD_SCAN_INTERVAL_MS, not on every
//     single loop() pass.
//   - A full scan is one write + one read per row (4 rows), each guarded
//     so a failed/missing expander is detected (Wire.endTransmission()
//     return code, Wire.requestFrom() available count) instead of hanging
//     or reading garbage.
//   - Debouncing is done in software against millis(), matching the
//     original Keypad library's behavior: a key must read the same on two
//     scans KEYPAD_DEBOUNCE_MS apart before it's accepted, and it only
//     fires once per physical press (on the press edge), not every scan
//     it stays held.
//   - keypadExpanderGetKey() is a drop-in replacement for the old
//     keypad.getKey(): returns the newly-pressed key once, or '\0'.
//
// Nothing else in this file (handleKey(), the main loop, etc.) needed to
// change -- it still just asks "was a key pressed?" once per loop().

char keys[4][4] = {
  {'1','2','3','A'},
  {'4','5','6','B'},
  {'7','8','9','C'},
  {'*','0','#','D'}
};

// P0-P3 = rows (driven low one at a time), P4-P7 = columns (read).
const uint8_t keypadRowMask[4] = {0x01, 0x02, 0x04, 0x08};

#define KEYPAD_SCAN_INTERVAL_MS  20UL   // how often we scan the whole matrix
#define KEYPAD_DEBOUNCE_MS       30UL   // stable time required before a press registers

bool keypadExpanderOK = false;

char keypadCandidateKey    = '\0';  // most recent raw scan result
unsigned long keypadCandidateSince = 0;
char keypadLastStableKey   = '\0';  // debounced key currently considered "down"
char keypadPendingKey      = '\0';  // press-edge event waiting to be consumed
unsigned long keypadLastScan = 0;

// Puts the expander back in the idle state: all 8 pins high (rows released,
// columns readable via their internal pull-up). Safe to call even if the
// expander isn't present -- endTransmission() just reports the error.
bool keypadExpanderIdle() {
  Wire.beginTransmission(KEYPAD_EXPANDER_ADDR);
  Wire.write((uint8_t)0xFF);
  return (Wire.endTransmission() == 0);
}

// One full pass over the matrix: drive each row low in turn and check the
// column bits. Returns the first pressed key found, or '\0' if none are
// (or the expander didn't ACK). Leaves the expander in the idle state.
char keypadRawScan() {
  bool ok = true;
  char found = '\0';

  for (uint8_t r = 0; r < 4 && found == '\0'; r++) {
    uint8_t out = (uint8_t)(0xFF & ~keypadRowMask[r]);

    Wire.beginTransmission(KEYPAD_EXPANDER_ADDR);
    Wire.write(out);
    if (Wire.endTransmission() != 0) {
      ok = false;
      break;
    }

    if (Wire.requestFrom((uint8_t)KEYPAD_EXPANDER_ADDR, (uint8_t)1) != 1) {
      ok = false;
      break;
    }
    uint8_t in = Wire.read();

    uint8_t cols = (in >> 4) & 0x0F;  // P4..P7
    for (uint8_t c = 0; c < 4; c++) {
      if (!(cols & (1 << c))) {
        found = keys[r][c];
        break;
      }
    }
  }

  keypadExpanderIdle();
  keypadExpanderOK = ok;
  return ok ? found : '\0';
}

// Call once per loop(). Non-blocking: throttles itself to
// KEYPAD_SCAN_INTERVAL_MS and never waits/delays.
void updateKeypadExpander() {
  unsigned long now = millis();
  if (now - keypadLastScan < KEYPAD_SCAN_INTERVAL_MS) return;
  keypadLastScan = now;

  char raw = keypadRawScan();

  if (raw != keypadCandidateKey) {
    // Reading changed since the last scan -- restart the debounce timer.
    keypadCandidateKey = raw;
    keypadCandidateSince = now;
    return;
  }

  if (now - keypadCandidateSince < KEYPAD_DEBOUNCE_MS) return;  // not stable yet

  // Reading has been stable for KEYPAD_DEBOUNCE_MS.
  if (raw != '\0' && raw != keypadLastStableKey) {
    // New press edge (wasn't down before, is down and stable now).
    keypadPendingKey = raw;
  }
  keypadLastStableKey = raw;  // '\0' here means the key was released
}

// Drop-in replacement for the old keypad.getKey(): returns the newly
// pressed key once, then '\0' until the next press.
char keypadExpanderGetKey() {
  char k = keypadPendingKey;
  keypadPendingKey = '\0';
  return k;
}

// ============================================================
// DISPLAYS
// ============================================================

Adafruit_SH1106G oled(128, 64, &Wire, -1);
LiquidCrystal_PCF8574 lcd(0x27);

bool oledOK = false;
bool lcdOK = false;
bool loraOK = false;

bool lcdDirty = true;
bool oledDirty = true;

// ============================================================
// DISPLAY SLEEP
// ============================================================

unsigned long lastActivityTime = 0;
bool displaysAsleep = false;

// ============================================================
// GPS
// ============================================================

HardwareSerial GPSserial(2);
TinyGPSPlus gps;

bool gpsDataSeen = false;
unsigned long lastGPSByteTime = 0;
unsigned long lastGPSStatusUpdate = 0;

char gpsLine[96];
uint8_t gpsLinePos = 0;

// ============================================================
// NOKIA MULTI-TAP
// ============================================================

const char *multiTap[10] = {
  ".,?!1",
  "ABC2",
  "DEF3",
  "GHI4",
  "JKL5",
  "MNO6",
  "PQRS7",
  "TUV8",
  "WXYZ9",
  " 0"
};

char message[MAX_MESSAGE_LEN + 1] = "";
uint16_t messageLength = 0;

char selectedKey = 0;
uint8_t selectedIndex = 0;
unsigned long lastKeyTime = 0;

// ============================================================
// INBOX
// ============================================================

#define MAX_INBOX 8

struct InboxMessage {
  char text[MAX_MESSAGE_LEN + 1];
  int rssi;
  float snr;
  uint32_t timestamp;
  uint8_t senderId;
  uint8_t type;
};

InboxMessage inbox[MAX_INBOX];
uint8_t inboxCount = 0;
uint8_t inboxViewIndex = 0;
uint8_t unreadCount = 0;
bool inboxSavePending = false;
unsigned long inboxSaveDue = 0;

// ============================================================
// NODE TABLE
// ============================================================

#define MAX_NODES 20

struct NodeInfo {
  bool used;
  uint8_t id;
  double lat;
  double lon;
  bool gpsValid;
  uint8_t battery;
  int rssi;
  float snr;
  bool sos;
  uint32_t lastSeenEpoch;
  uint32_t lastSeenMillis;
  uint8_t lastHour;
  uint8_t lastMinute;
  uint8_t lastSecond;

  // --- added: distance/bearing from THIS node to that node ---
  bool hasDistance;
  double distanceKm;
  double bearingDeg; // 0-360, 0 = true North, measured from us to them
};

NodeInfo nodes[MAX_NODES];

bool nodesDirty = false;
unsigned long lastNodeSave = 0;

double baseLat = 0.0;
double baseLon = 0.0;
bool baseGPSValid = false;

// ============================================================
// SCREEN SYSTEM
// ============================================================

enum Screen {
  MESSAGE_SCREEN,
  INBOX_SCREEN,
  MENU_SCREEN,
  GPS_SCREEN,
  BATTERY_SCREEN,
  STATUS_SCREEN,
  SETTINGS_SCREEN,
  NETWORK_SCREEN,
  DESTINATION_SCREEN,
  NODE_DETAIL_SCREEN
};

Screen screen = MESSAGE_SCREEN;

uint8_t networkViewIndex = 0;
uint8_t nodeDetailIndex = 0;
uint8_t nodeDetailPage = 0;

// ============================================================
// DEVICE ID SETTINGS
// ============================================================

char idEditBuffer[4] = "";
uint8_t idEditLen = 0;

// ============================================================
// DESTINATION SELECTION
// ============================================================

#define MAX_RECIPIENTS 8

uint8_t recipients[MAX_RECIPIENTS];
uint8_t recipientCount = 0;
bool destinationBroadcast = false;
bool destinationSendLocation = false;

// AI composition mode: the field operator can compose a question and send
// it directly to the base node as TYPE_AI_REQUEST.
bool composeModeAI = false;

char destEntry[4] = "";
uint8_t destEntryLen = 0;

// ============================================================
// TX ENGINE
// ============================================================

volatile bool txDoneFlag = false;

void onTxDone() {
  txDoneFlag = true;
}

bool transmitting = false;
unsigned long txStart = 0;
uint8_t currentTxType = 0;

// Message transmission queue.
// For group sends, one complete unicast transfer is done per recipient.
struct TxJob {
  bool active;
  uint8_t type;
  uint8_t dest;
  uint8_t msgId;
  uint8_t fragIndex;
  uint8_t fragCount;
  uint16_t totalLen;
  uint8_t retries;
  uint8_t plainLen;
  char text[MAX_MESSAGE_LEN + 1];
  double lat;
  double lon;
  uint8_t battery;
  bool gpsValid;
  bool sos;
};

TxJob txJob;

uint8_t nextMsgId = 0;

// ACK waiting
bool waitingForAck = false;
uint8_t awaitingAckSender = 0;
uint8_t awaitingAckMsgId = 0;
uint8_t awaitingAckFrag = 0;
unsigned long ackWaitStart = 0;

enum AckState {
  ACK_NONE,
  ACK_PENDING,
  ACK_OK,
  ACK_FAILED
};

AckState ackState = ACK_NONE;
unsigned long ackDisplayUntil = 0;

// ============================================================
// GROUP SEND RESULT TRACKING (added)
// ============================================================

enum GroupResultState {
  GROUP_RESULT_PENDING,
  GROUP_RESULT_OK,
  GROUP_RESULT_FAIL
};

GroupResultState groupResults[MAX_RECIPIENTS];

// ============================================================
// BROADCAST TEXT AUTO-REPEAT (added)
// ============================================================

bool broadcastRepeatPending = false;
uint8_t broadcastRepeatsLeft = 0;
unsigned long broadcastRepeatDue = 0;
char lastBroadcastText[MAX_MESSAGE_LEN + 1] = "";
uint16_t lastBroadcastLen = 0;
uint8_t lastBroadcastMsgId = 0;

// ============================================================
// RX REASSEMBLY (rewritten as a small pool of slots)
// ============================================================

struct RxAssembly {
  bool active;
  uint8_t sender;
  uint8_t msgId;
  uint8_t type;
  uint8_t fragCount;
  uint16_t totalLen;
  uint32_t receivedMask;
  char text[MAX_MESSAGE_LEN + 1];
  unsigned long lastFragmentMillis;
};

RxAssembly rxSlots[MAX_RX_SLOTS];

// ============================================================
// REPLAY PROTECTION (added)
// ============================================================

struct SeenNonce {
  bool used;
  uint8_t sender;
  uint8_t nonce[NONCE_LEN];
  uint32_t seenAtMillis;
};

SeenNonce seenNonces[SEEN_CACHE_SIZE];
uint8_t seenNonceCursor = 0;

// --- added (bug report #2): recently-completed-message dedup ---
// Broadcast text is repeated a few times with the SAME sender+msgId
// (see updateBroadcastRepeat()/lastBroadcastMsgId) since it can't be
// ACKed. Once fully reassembled and delivered once, later repeats of
// that same logical message should be recognized and dropped, not
// delivered to the inbox again.
#define COMPLETED_CACHE_SIZE   8
#define COMPLETED_WINDOW_MS    30000UL   // comfortably longer than the
                                          // whole broadcast repeat burst

struct CompletedMsg {
  bool used;
  uint8_t sender;
  uint8_t msgId;
  uint8_t type;
  unsigned long atMillis;
};

CompletedMsg completedMsgs[COMPLETED_CACHE_SIZE];
uint8_t completedMsgCursor = 0;

bool isRecentlyCompleted(uint8_t sender, uint8_t msgId, uint8_t type) {
  for (uint8_t i = 0; i < COMPLETED_CACHE_SIZE; i++) {
    if (!completedMsgs[i].used) continue;
    if (millis() - completedMsgs[i].atMillis > COMPLETED_WINDOW_MS) continue;

    if (completedMsgs[i].sender == sender &&
        completedMsgs[i].msgId == msgId &&
        completedMsgs[i].type == type) {
      return true;
    }
  }
  return false;
}

void rememberCompleted(uint8_t sender, uint8_t msgId, uint8_t type) {
  completedMsgs[completedMsgCursor].used = true;
  completedMsgs[completedMsgCursor].sender = sender;
  completedMsgs[completedMsgCursor].msgId = msgId;
  completedMsgs[completedMsgCursor].type = type;
  completedMsgs[completedMsgCursor].atMillis = millis();
  completedMsgCursor = (completedMsgCursor + 1) % COMPLETED_CACHE_SIZE;
}

// ============================================================
// SOS
// ============================================================

bool sosActive = false;
bool lastSOSButton = HIGH;
unsigned long lastSOSChange = 0;
unsigned long lastSOSRepeat = 0;

// Fix (bug report #1): SOS_CLEAR repeat-burst state.
bool sosClearPending = false;
uint8_t sosClearRepeatsLeft = 0;
unsigned long sosClearRepeatDue = 0;

// ============================================================
// BATTERY
// ============================================================

float batteryVoltage = 0.0f;
int batteryPercent = 0;
unsigned long lastBatteryRead = 0;

// --- added: smoothing state for the fluctuating-battery-% fix ---
float batteryVoltageFiltered = 0.0f;
bool batteryFilterSeeded = false;

const float BATTERY_CALIBRATION = 1.000f;

struct BatteryPoint {
  float voltage;
  int percent;
};

const BatteryPoint batteryCurve[] = {
  {8.40f, 100},
  {8.30f, 98},
  {8.20f, 95},
  {8.10f, 93},
  {8.00f, 90},
  {7.90f, 82},
  {7.80f, 72},
  {7.70f, 60},
  {7.60f, 48},
  {7.50f, 36},
  {7.40f, 25},
  {7.30f, 15},
  {7.20f, 7},
  {7.10f, 3},
  {6.40f, 0}
};

const int BATTERY_CURVE_SIZE =
  sizeof(batteryCurve) / sizeof(batteryCurve[0]);

// ============================================================
// RADIO STATISTICS
// ============================================================

int lastRSSI = 0;
float lastSNR = 0.0f;

uint8_t lastRxSenderId = 0xFF;
uint8_t lastRxMsgId = 0xFF;
uint8_t lastRxFrag = 0xFF;

// ============================================================
// BUZZER
// ============================================================
// Active buzzer: it has its own internal oscillator and only needs a
// logic HIGH/LOW to turn on/off -- it always sounds the same fixed
// tone no matter what frequency you'd feed a passive buzzer, so
// `frequency` is intentionally ignored here and kept only so every
// existing beep(freq, duration) call site above didn't need editing.
// Different alerts are still distinguishable by duration/pattern
// (short click vs long buzz), just not by pitch.
//
// Most small active-buzzer modules (VCC/GND/I-O, driven through a
// transistor on the module) are active-HIGH: HIGH = sound, LOW =
// silent, as used below. If yours stays silent, swap HIGH/LOW in
// beep() and updateBuzzer() -- it's wired active-low.

bool buzzerActive = false;
unsigned long buzzerStart = 0;
unsigned long buzzerDuration = 0;

void beep(unsigned int frequency, unsigned long duration) {
  (void)frequency;  // active buzzer has a fixed tone; can't be varied
  digitalWrite(BUZZER_PIN, HIGH);
  buzzerActive = true;
  buzzerStart = millis();
  buzzerDuration = duration;
}

void updateBuzzer() {
  if (!buzzerActive) return;

  if (millis() - buzzerStart >= buzzerDuration) {
    digitalWrite(BUZZER_PIN, LOW);
    buzzerActive = false;
  }
}

// ============================================================
// FLASH STORAGE
// ============================================================

Preferences prefs;

void loadSettings() {
  prefs.begin("lora_term", true);
  deviceId = prefs.getUChar("devId", 1);
  if (deviceId == 0 || deviceId == BROADCAST_ID) deviceId = 1;
  prefs.end();
}

void saveDeviceId() {
  prefs.begin("lora_term", false);
  prefs.putUChar("devId", deviceId);
  prefs.end();
}

void loadInbox() {
  prefs.begin("lora_term", true);

  size_t storedLen = prefs.getBytesLength("inboxData");

  if (storedLen == sizeof(inbox)) {
    prefs.getBytes("inboxData", inbox, sizeof(inbox));
    inboxCount = prefs.getUChar("inboxCnt", 0);
    if (inboxCount > MAX_INBOX) inboxCount = MAX_INBOX;
  } else {
    inboxCount = 0;
    memset(inbox, 0, sizeof(inbox));
  }

  prefs.end();
}

void saveInbox() {
  prefs.begin("lora_term", false);
  prefs.putBytes("inboxData", inbox, sizeof(inbox));
  prefs.putUChar("inboxCnt", inboxCount);
  prefs.end();
}

// --- added: node table persistence ---

void loadNodes() {
  prefs.begin("lora_term", true);

  size_t storedLen = prefs.getBytesLength("nodeData");

  if (storedLen == sizeof(nodes)) {
    prefs.getBytes("nodeData", nodes, sizeof(nodes));

    // millis() resets to 0 on every reboot, so a "lastSeenMillis" value
    // saved from a previous session is meaningless now. Force restored
    // nodes to look stale until we actually hear from them again this
    // session -- that's the honest state, since we don't know if they're
    // still alive.
    for (int i = 0; i < MAX_NODES; i++) {
      if (nodes[i].used) {
        nodes[i].lastSeenMillis = 0;
        nodes[i].hasDistance = false;
      }
    }
  } else {
    memset(nodes, 0, sizeof(nodes));
  }

  prefs.end();
}

void saveNodes() {
  prefs.begin("lora_term", false);
  prefs.putBytes("nodeData", nodes, sizeof(nodes));
  prefs.end();
}

void updateNodeStorage() {
  if (nodesDirty && millis() - lastNodeSave >= NODE_SAVE_INTERVAL) {
    saveNodes();
    nodesDirty = false;
    lastNodeSave = millis();
  }
}

// ============================================================
// HELPERS
// ============================================================

void updateLCD() {
  lcdDirty = true;
}

void updateOLED() {
  oledDirty = true;
}

void wakeDisplays() {
  if (displaysAsleep) {
    displaysAsleep = false;
    if (lcdOK) lcd.setBacklight(255);
    updateLCD();
    updateOLED();
  }
  lastActivityTime = millis();
}

void updateIdleSleep() {
  if (displaysAsleep) return;
  if (transmitting || waitingForAck) return;

  if (millis() - lastActivityTime >= IDLE_TIMEOUT_MS) {
    displaysAsleep = true;

    if (lcdOK) {
      lcd.clear();
      lcd.setBacklight(0);
    }

    if (oledOK) {
      oled.clearDisplay();
      oled.display();
    }
  }
}

void printLCDLine(const char *text) {
  lcd.print(text);
  size_t len = strlen(text);
  for (size_t i = len; i < 16; i++) lcd.print(' ');
}

int calculateBatteryPercent(float voltage) {
  if (voltage >= batteryCurve[0].voltage) return 100;
  if (voltage <= batteryCurve[BATTERY_CURVE_SIZE - 1].voltage) return 0;

  for (int i = 0; i < BATTERY_CURVE_SIZE - 1; i++) {
    float highVoltage = batteryCurve[i].voltage;
    float lowVoltage = batteryCurve[i + 1].voltage;

    if (voltage <= highVoltage && voltage >= lowVoltage) {
      int highPercent = batteryCurve[i].percent;
      int lowPercent = batteryCurve[i + 1].percent;

      float fraction = (voltage - lowVoltage) /
                       (highVoltage - lowVoltage);

      float result = lowPercent +
                     fraction * (highPercent - lowPercent);

      return constrain((int)(result + 0.5f), 0, 100);
    }
  }

  return 0;
}

// Fix (bug report #8): days since the Unix epoch for a UTC calendar
// date, with no dependency on libc timezone state (unlike mktime()).
// Standard "days_from_civil" algorithm (Howard Hinnant), valid for the
// full range of dates GPS can report.
static int32_t daysFromCivilUTC(int32_t y, uint32_t m, uint32_t d) {
  y -= (m <= 2);
  int32_t era = (y >= 0 ? y : y - 399) / 400;
  uint32_t yoe = (uint32_t)(y - era * 400);                  // [0, 399]
  uint32_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;  // [0, 365]
  uint32_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;       // [0, 146096]
  return era * 146097 + (int32_t)doe - 719468;
}

uint32_t gpsEpoch() {
  if (!gps.date.isValid() || !gps.time.isValid()) return 0;

  int32_t days = daysFromCivilUTC(gps.date.year(), gps.date.month(), gps.date.day());

  // Explicitly UTC -- GPS time already is UTC, and this no longer
  // passes through mktime()/libc timezone handling at all.
  int64_t epoch = (int64_t)days * 86400LL
                 + (int64_t)gps.time.hour() * 3600LL
                 + (int64_t)gps.time.minute() * 60LL
                 + (int64_t)gps.time.second();

  return (uint32_t)epoch;
}

String gpsTimeString() {
  if (!gps.time.isValid()) return "--:--:--";

  char b[12];
  snprintf(b, sizeof(b), "%02d:%02d:%02d",
           gps.time.hour(),
           gps.time.minute(),
           gps.time.second());
  return String(b);
}

double haversineKm(double lat1, double lon1, double lat2, double lon2) {
  const double R = 6371.0;
  const double DEG = 0.017453292519943295;

  double p1 = lat1 * DEG;
  double p2 = lat2 * DEG;
  double dLat = (lat2 - lat1) * DEG;
  double dLon = (lon2 - lon1) * DEG;

  double a = sin(dLat / 2.0) * sin(dLat / 2.0) +
             cos(p1) * cos(p2) *
             sin(dLon / 2.0) * sin(dLon / 2.0);

  double c = 2.0 * atan2(sqrt(a), sqrt(1.0 - a));
  return R * c;
}

// --- added: bearing + compass helpers for the distance/direction feature ---

double calculateBearingDeg(double lat1, double lon1, double lat2, double lon2) {
  const double DEG = 0.017453292519943295;
  const double RAD2DEG = 57.29577951308232;

  double phi1 = lat1 * DEG;
  double phi2 = lat2 * DEG;
  double deltaLon = (lon2 - lon1) * DEG;

  double y = sin(deltaLon) * cos(phi2);
  double x = cos(phi1) * sin(phi2) -
             sin(phi1) * cos(phi2) * cos(deltaLon);

  double theta = atan2(y, x) * RAD2DEG;
  return fmod(theta + 360.0, 360.0);
}

const char* compassDirection(double bearingDeg) {
  static const char* dirs[8] = {"N", "NE", "E", "SE", "S", "SW", "W", "NW"};
  int index = ((int)((bearingDeg + 22.5) / 45.0)) % 8;
  if (index < 0) index += 8;
  return dirs[index];
}

// Returns this node's own current position: live GPS fix for a field
// node, or the tracked base position if this is the base node.
bool getOwnPosition(double &lat, double &lon) {
  if (IS_BASE_NODE) {
    if (!baseGPSValid) return false;
    lat = baseLat;
    lon = baseLon;
    return true;
  }
  if (!gps.location.isValid()) return false;
  lat = gps.location.lat();
  lon = gps.location.lng();
  return true;
}

// --- added (bug report #9): recalc distances when OUR fix appears ---
// updateNodeFromPacket() only (re)computes a node's distance/bearing
// when a packet arrives FROM that node. If we didn't have our own GPS
// fix yet when node 5's location came in, its distance stays "unknown"
// even after we get a fix -- nothing re-triggers the calculation until
// node 5 happens to transmit again. Watch for our own fix going from
// invalid to valid and backfill every already-known node in one pass.
bool ownPositionWasValid = false;

void recalcAllNodeDistances() {
  double ownLat, ownLon;
  if (!getOwnPosition(ownLat, ownLon)) return;

  for (uint8_t i = 0; i < MAX_NODES; i++) {
    if (!nodes[i].used || !nodes[i].gpsValid) continue;
    nodes[i].distanceKm = haversineKm(ownLat, ownLon, nodes[i].lat, nodes[i].lon);
    nodes[i].bearingDeg = calculateBearingDeg(ownLat, ownLon, nodes[i].lat, nodes[i].lon);
    nodes[i].hasDistance = true;
  }
}

void updateOwnPositionTransition() {
  double ownLat, ownLon;
  bool nowValid = getOwnPosition(ownLat, ownLon);

  if (nowValid && !ownPositionWasValid) {
    recalcAllNodeDistances();
  }
  ownPositionWasValid = nowValid;
}

// ============================================================
// NODE TABLE
// ============================================================

int findNode(uint8_t id) {
  for (int i = 0; i < MAX_NODES; i++) {
    if (nodes[i].used && nodes[i].id == id) return i;
  }
  return -1;
}

int ensureNode(uint8_t id) {
  if (id == 0 || id == BROADCAST_ID) return -1;

  int existing = findNode(id);
  if (existing >= 0) return existing;

  for (int i = 0; i < MAX_NODES; i++) {
    if (!nodes[i].used) {
      memset(&nodes[i], 0, sizeof(NodeInfo));
      nodes[i].used = true;
      nodes[i].id = id;
      nodes[i].battery = 0;
      nodes[i].lastSeenMillis = millis();
      return i;
    }
  }

  // Table full: evict the least-recently-seen node so we can track
  // whoever we're actually hearing from right now.
  int oldest = 0;
  unsigned long oldestTime = nodes[0].lastSeenMillis;
  for (int i = 1; i < MAX_NODES; i++) {
    if (nodes[i].lastSeenMillis < oldestTime) {
      oldestTime = nodes[i].lastSeenMillis;
      oldest = i;
    }
  }

  Serial.print("NODE TABLE FULL - evicting #");
  Serial.println(nodes[oldest].id);

  memset(&nodes[oldest], 0, sizeof(NodeInfo));
  nodes[oldest].used = true;
  nodes[oldest].id = id;
  nodes[oldest].battery = 0;
  nodes[oldest].lastSeenMillis = millis();
  return oldest;
}

void updateNodeFromPacket(
  uint8_t id,
  bool hasGPS,
  double lat,
  double lon,
  uint8_t battery,
  bool sos,
  int rssi,
  float snr
) {
  int i = ensureNode(id);
  if (i < 0) return;

  if (hasGPS) {
    nodes[i].lat = lat;
    nodes[i].lon = lon;
    nodes[i].gpsValid = true;

    // --- added: compute distance + bearing from us to this node ---
    double ownLat, ownLon;
    if (getOwnPosition(ownLat, ownLon)) {
      nodes[i].distanceKm = haversineKm(ownLat, ownLon, lat, lon);
      nodes[i].bearingDeg = calculateBearingDeg(ownLat, ownLon, lat, lon);
      nodes[i].hasDistance = true;
    } else {
      nodes[i].hasDistance = false;
    }
  }

  if (battery <= 100) nodes[i].battery = battery;
  nodes[i].sos = sos;
  nodes[i].rssi = rssi;
  nodes[i].snr = snr;
  nodes[i].lastSeenMillis = millis();

  uint32_t ep = gpsEpoch();
  if (ep != 0) {
    nodes[i].lastSeenEpoch = ep;
    nodes[i].lastHour = gps.time.hour();
    nodes[i].lastMinute = gps.time.minute();
    nodes[i].lastSecond = gps.time.second();
  }

  nodesDirty = true;
}

// ============================================================
// XOR CIPHER
// ============================================================

void makeNonce(
  uint8_t nonce[NONCE_LEN],
  uint8_t sender,
  uint8_t msgId,
  uint8_t frag,
  uint8_t type
) {
  // Nonce must be unique for each encrypted packet.
  // Add random boot/session bytes + packet identity.
  static uint32_t bootNonce = 0;
  static bool initialized = false;

  if (!initialized) {
    bootNonce = esp_random();
    initialized = true;
  }

  memcpy(nonce, &bootNonce, 4);
  nonce[4] = sender;
  nonce[5] = msgId;
  nonce[6] = frag;
  nonce[7] = type;

  uint32_t r = esp_random();
  memcpy(nonce + 8, &r, 4);
}

// Simple XOR stream: keystream byte i = key[i % 16] ^ nonce[i % 12].
// The per-packet random nonce keeps identical plaintexts from producing
// identical ciphertext. Same function encrypts and decrypts.
void xorCrypt(
  const uint8_t *in,
  size_t len,
  const uint8_t nonce[NONCE_LEN],
  uint8_t *out
) {
  for (size_t i = 0; i < len; i++) {
    out[i] = in[i] ^ XOR_KEY[i % XOR_KEY_LEN] ^ nonce[i % NONCE_LEN];
  }
}

// --- added: replay protection ---

bool isReplayNonce(uint8_t sender, const uint8_t *nonce) {
  for (uint8_t i = 0; i < SEEN_CACHE_SIZE; i++) {
    if (!seenNonces[i].used) continue;
    if (millis() - seenNonces[i].seenAtMillis > REPLAY_WINDOW_MS) continue;

    if (seenNonces[i].sender == sender &&
        memcmp(seenNonces[i].nonce, nonce, NONCE_LEN) == 0) {
      return true;
    }
  }
  return false;
}

void rememberNonce(uint8_t sender, const uint8_t *nonce) {
  seenNonces[seenNonceCursor].used = true;
  seenNonces[seenNonceCursor].sender = sender;
  memcpy(seenNonces[seenNonceCursor].nonce, nonce, NONCE_LEN);
  seenNonces[seenNonceCursor].seenAtMillis = millis();
  seenNonceCursor = (seenNonceCursor + 1) % SEEN_CACHE_SIZE;
}

// ============================================================
// PACKET HELPERS
// ============================================================

// DATA/LOCATION/SOS packet header after protocol version:
// type, sender, destination, msgId, fragIndex, fragCount,
// totalLen(2), plainLen, flags
#define DATA_HEADER_LEN 11

bool sendEncryptedFragment(
  uint8_t type,
  uint8_t dest,
  uint8_t msgId,
  uint8_t fragIndex,
  uint8_t fragCount,
  uint16_t totalLen,
  const uint8_t *plain,
  uint8_t plainLen,
  uint8_t flags,
  bool includeMetadata,
  bool gpsFixValid,
  double lat,
  double lon,
  uint8_t battery,
  bool sos
) {
  if (!loraOK || transmitting) return false;

  uint8_t packet[220];
  uint16_t pos = 0;

  // Version + header are sent in clear (not encrypted).
  packet[pos++] = PROTOCOL_VERSION;
  packet[pos++] = type;
  packet[pos++] = deviceId;
  packet[pos++] = dest;
  packet[pos++] = msgId;
  packet[pos++] = fragIndex;
  packet[pos++] = fragCount;
  packet[pos++] = totalLen & 0xFF;
  packet[pos++] = (totalLen >> 8) & 0xFF;
  packet[pos++] = plainLen;
  packet[pos++] = flags;

  uint8_t nonce[NONCE_LEN];
  uint8_t cipher[100];

  // For metadata packets, append metadata to the plaintext.
  uint8_t work[100];
  uint8_t workLen = 0;

  if (includeMetadata) {
    // Metadata format:
    // byte0 = metadata flags: bit0 GPS valid, bit1 SOS, bit2...
    // bytes1..8 latitude double
    // bytes9..16 longitude double
    // byte17 battery
    // bytes18..21 GPS epoch (UTC, 0 if unavailable)
    uint8_t metaFlags = 0;
    if (gpsFixValid) metaFlags |= 0x01;
    if (sos) metaFlags |= 0x02;

    work[workLen++] = metaFlags;

    if (gpsFixValid) {
      memcpy(work + workLen, &lat, sizeof(double));
      workLen += sizeof(double);

      memcpy(work + workLen, &lon, sizeof(double));
      workLen += sizeof(double);
    } else {
      double z = 0.0;
      memcpy(work + workLen, &z, sizeof(double));
      workLen += sizeof(double);
      memcpy(work + workLen, &z, sizeof(double));
      workLen += sizeof(double);
    }

    work[workLen++] = battery;

    uint32_t ep = gpsEpoch();
    memcpy(work + workLen, &ep, sizeof(uint32_t));
    workLen += sizeof(uint32_t);

    if (plainLen > 0) {
      memcpy(work + workLen, plain, plainLen);
      workLen += plainLen;
    }
  } else {
    memcpy(work, plain, plainLen);
    workLen = plainLen;
  }

  // Update actual plaintext length in header if metadata was added.
  // The header byte 9 must match workLen, so rewrite packet[9].
  packet[9] = workLen;

  makeNonce(nonce, deviceId, txJob.msgId, txJob.fragIndex, txJob.type);
  xorCrypt(work, workLen, nonce, cipher);

  memcpy(packet + pos, nonce, NONCE_LEN);
  pos += NONCE_LEN;

  memcpy(packet + pos, cipher, workLen);
  pos += workLen;

  txDoneFlag = false;
  currentTxType = type;

  LoRa.beginPacket();
  LoRa.write(packet, pos);
  LoRa.endPacket(true);

  transmitting = true;
  txStart = millis();

  return true;
}

// ACK packet (plain, unauthenticated):
// version, TYPE_ACK, sender, destination, msgId, fragIndex
#define ACK_HEADER_LEN 6
#define ACK_PACKET_LEN ACK_HEADER_LEN

void sendAck(uint8_t toDevice, uint8_t msgId, uint8_t fragIndex) {
  if (!loraOK || transmitting) return;

  uint8_t packet[ACK_PACKET_LEN];

  packet[0] = PROTOCOL_VERSION;
  packet[1] = TYPE_ACK;
  packet[2] = deviceId;
  packet[3] = toDevice;
  packet[4] = msgId;
  packet[5] = fragIndex;

  txDoneFlag = false;
  currentTxType = TYPE_ACK;

  LoRa.beginPacket();
  LoRa.write(packet, ACK_PACKET_LEN);
  LoRa.endPacket(true);

  transmitting = true;
  txStart = millis();
}

// ============================================================
// TX QUEUE / FRAGMENTATION
// ============================================================

void clearTxJob() {
  memset(&txJob, 0, sizeof(txJob));
}

void startTypedTextTransferTo(uint8_t dest, uint8_t textType, const char *text, uint16_t len) {
  if (len == 0 || dest == 0 || len > MAX_MESSAGE_LEN) return;

  clearTxJob();

  txJob.active = true;
  txJob.type = textType;
  txJob.dest = dest;
  txJob.msgId = ++nextMsgId;

  if (nextMsgId == 0) nextMsgId = 1;

  txJob.totalLen = len;
  txJob.fragCount = (len + FRAGMENT_PLAIN_LEN - 1) / FRAGMENT_PLAIN_LEN;
  if (txJob.fragCount == 0) txJob.fragCount = 1;

  txJob.fragIndex = 0;
  txJob.retries = 0;

  memcpy(txJob.text, text, len);
  txJob.text[len] = '\0';

  txJob.gpsValid = getOwnPosition(txJob.lat, txJob.lon);
  txJob.battery = batteryPercent;
  txJob.sos = sosActive;

  // Fix: broadcastRepeatsLeft was declared but never seeded anywhere,
  // so the auto-repeat burst below (see finishTxJobSuccess()) could
  // never actually engage. Cancel any repeat burst left over from a
  // previous broadcast, then arm a fresh one only for broadcast text.
  broadcastRepeatPending = false;
  broadcastRepeatsLeft =
    (dest == BROADCAST_ID && textType == TYPE_DATA) ? BROADCAST_TEXT_REPEATS : 0;

  Serial.print("START TX TYPE=");
  Serial.print(textType, HEX);
  Serial.print(" -> #");
  Serial.print(dest);
  Serial.print(" fragments=");
  Serial.println(txJob.fragCount);

  ackState = ACK_PENDING;
  ackDisplayUntil = 0;
  updateLCD();
  updateOLED();
}

void startTextTransferTo(uint8_t dest) {
  if (messageLength == 0 || dest == 0) return;
  startTypedTextTransferTo(dest, TYPE_DATA, message, messageLength);
}

// Rebuilds a txJob directly from the last broadcast text, without
// touching the live `message` buffer (which may have new content by
// the time a repeat fires).
void startBroadcastRepeatTransfer() {
  if (lastBroadcastLen == 0) return;

  clearTxJob();

  txJob.active = true;
  txJob.type = TYPE_DATA;
  txJob.dest = BROADCAST_ID;

  // Fix (bug report #2): a repeat of the same broadcast text is the
  // same logical message, not a new one -- reuse its original msgId
  // (captured in finishTxJobSuccess()) rather than incrementing
  // nextMsgId. The receiver's dedup cache keys on (sender, msgId,
  // type), so this is what makes repeats collapse into one message.
  txJob.msgId = lastBroadcastMsgId;
  txJob.fragCount =
    (lastBroadcastLen + FRAGMENT_PLAIN_LEN - 1) / FRAGMENT_PLAIN_LEN;
  if (txJob.fragCount == 0) txJob.fragCount = 1;

  txJob.fragIndex = 0;
  txJob.retries = 0;

  memcpy(txJob.text, lastBroadcastText, lastBroadcastLen);
  txJob.text[lastBroadcastLen] = '\0';

  txJob.gpsValid = getOwnPosition(txJob.lat, txJob.lon);
  txJob.battery = batteryPercent;
  txJob.sos = sosActive;

  Serial.println("BROADCAST AUTO-REPEAT");
}

void startLocationTransferTo(uint8_t dest) {
  clearTxJob();

  txJob.active = true;
  txJob.type = TYPE_LOCATION;
  txJob.dest = dest;
  txJob.msgId = ++nextMsgId;
  if (nextMsgId == 0) nextMsgId = 1;

  txJob.fragCount = 1;
  txJob.fragIndex = 0;
  txJob.totalLen = 0;
  txJob.retries = 0;

  txJob.gpsValid = getOwnPosition(txJob.lat, txJob.lon);
  txJob.battery = batteryPercent;
  txJob.sos = sosActive;

  ackState = ACK_PENDING;
  updateLCD();
  updateOLED();
}

void startSOSTransferTo(uint8_t dest) {
  clearTxJob();

  txJob.active = true;
  txJob.type = TYPE_SOS;
  txJob.dest = dest;
  txJob.msgId = ++nextMsgId;
  if (nextMsgId == 0) nextMsgId = 1;

  txJob.fragCount = 1;
  txJob.fragIndex = 0;
  txJob.totalLen = 0;
  txJob.retries = 0;

  txJob.gpsValid = getOwnPosition(txJob.lat, txJob.lon);
  txJob.battery = batteryPercent;
  txJob.sos = true;

  ackState = ACK_PENDING;
  updateLCD();
  updateOLED();
}

void beginNextFragment() {
  if (!txJob.active || transmitting || waitingForAck) return;

  uint8_t plain[FRAGMENT_PLAIN_LEN];
  uint8_t plainLen = 0;

  bool metadataPacket =
    (txJob.type == TYPE_LOCATION || txJob.type == TYPE_SOS ||
     txJob.type == TYPE_HEARTBEAT);

  if (txJob.type == TYPE_DATA ||
      txJob.type == TYPE_AI_REQUEST ||
      txJob.type == TYPE_AI_RESPONSE ||
      txJob.type == TYPE_STATUS) {
    uint16_t start = txJob.fragIndex * FRAGMENT_PLAIN_LEN;
    uint16_t remaining = txJob.totalLen - start;

    plainLen = (remaining > FRAGMENT_PLAIN_LEN)
             ? FRAGMENT_PLAIN_LEN
             : remaining;

    memcpy(plain, txJob.text + start, plainLen);
  }

  uint8_t flags = FLAG_ENCRYPTED;
  if (txJob.fragIndex == txJob.fragCount - 1) flags |= FLAG_LAST;

  if (!sendEncryptedFragment(
        txJob.type,
        txJob.dest,
        txJob.msgId,
        txJob.fragIndex,
        txJob.fragCount,
        txJob.totalLen,
        plain,
        plainLen,
        flags,
        metadataPacket,
        txJob.gpsValid,
        txJob.lat,
        txJob.lon,
        txJob.battery,
        txJob.sos
      )) {
    return;
  }

  // Direct transfers use ACK per fragment.
  if (txJob.dest != BROADCAST_ID) {
    waitingForAck = true;
    awaitingAckSender = txJob.dest;
    awaitingAckMsgId = txJob.msgId;
    awaitingAckFrag = txJob.fragIndex;
    ackWaitStart = millis();
  } else {
    // Broadcast has no ACK. Advance after radio TX completes.
    waitingForAck = false;
  }
}

uint8_t groupTxIndex = 0;
bool groupTxActive = false;

void finishTxJobSuccess() {
  Serial.println("TRANSFER COMPLETE");

  ackState = ACK_OK;
  ackDisplayUntil = millis() + 5000UL;

  uint8_t completedType = txJob.type;
  uint8_t completedDest = txJob.dest;

  if (IS_BASE_NODE) {
    Serial.print("@RANGER|TX_DONE|");
    Serial.print(completedDest);
    Serial.print("|");
    Serial.print(completedType);
    Serial.print("|");
    Serial.println(txJob.msgId);
  }

  if (groupTxActive && groupTxIndex < MAX_RECIPIENTS) {
    groupResults[groupTxIndex] = GROUP_RESULT_OK;
  }

  bool keepMessageForGroup =
    (groupTxActive && completedType == TYPE_DATA &&
     groupTxIndex + 1 < recipientCount);

  // Fix (bug report #2): stash the broadcast's text/length/msgId here,
  // while txJob still holds them, so startBroadcastRepeatTransfer() can
  // actually resend the same logical message later. This was missing
  // entirely before, so the auto-repeat feature silently never fired.
  if (completedType == TYPE_DATA && completedDest == BROADCAST_ID) {
    lastBroadcastLen = txJob.totalLen;
    memcpy(lastBroadcastText, txJob.text, lastBroadcastLen);
    lastBroadcastText[lastBroadcastLen] = '\0';
    lastBroadcastMsgId = txJob.msgId;
  }

  if (completedType == TYPE_DATA && !keepMessageForGroup) {
    messageLength = 0;
    message[0] = '\0';
    selectedKey = 0;
    selectedIndex = 0;
  }

  clearTxJob();
  waitingForAck = false;

  updateLCD();
  updateOLED();

  beep(2600, 80);

  // Broadcast text has no ACK, so give it a couple of automatic
  // repeats to improve the odds every listener gets it intact.
  if (completedType == TYPE_DATA && completedDest == BROADCAST_ID &&
      broadcastRepeatsLeft > 0) {
    broadcastRepeatsLeft--;
    broadcastRepeatPending = true;
    broadcastRepeatDue = millis() + BROADCAST_REPEAT_DELAY_MS;
  }
}

void finishTxJobFailure() {
  Serial.println("TRANSFER FAILED");

  if (IS_BASE_NODE && txJob.active) {
    Serial.print("@RANGER|TX_FAIL|");
    Serial.print(txJob.dest);
    Serial.print("|");
    Serial.print(txJob.type);
    Serial.print("|");
    Serial.println(txJob.msgId);
  }

  ackState = ACK_FAILED;
  ackDisplayUntil = millis() + 5000UL;

  bool wasGroup = groupTxActive;

  if (wasGroup && groupTxIndex < MAX_RECIPIENTS) {
    groupResults[groupTxIndex] = GROUP_RESULT_FAIL;
  }

  clearTxJob();
  waitingForAck = false;

  updateLCD();
  updateOLED();

  beep(400, 250);

  // A failed recipient should not stop the rest of the group.
  if (wasGroup) {
    continueGroupTransfer();
  }
}

void updateTX() {
  // Complete radio transmission.
  if (transmitting) {
    if (txDoneFlag) {
      txDoneFlag = false;
      transmitting = false;

      if (currentTxType == TYPE_ACK) {
        return;
      }

      if (txJob.active) {
        if (txJob.dest == BROADCAST_ID) {
          // Broadcast: no ACK, move to next fragment.
          txJob.fragIndex++;

          if (txJob.fragIndex >= txJob.fragCount) {
            finishTxJobSuccess();
          } else {
            beginNextFragment();
          }
        }
      }

      updateLCD();
      updateOLED();
    }

    if (transmitting && millis() - txStart >= TX_TIMEOUT) {
      transmitting = false;
      Serial.println("RADIO TX TIMEOUT");

      if (txJob.active && txJob.dest != BROADCAST_ID) {
        waitingForAck = false;

        if (txJob.retries < MAX_RETRIES) {
          txJob.retries++;
        } else {
          finishTxJobFailure();
        }
      } else if (txJob.active) {
        finishTxJobFailure();
      }
    }
  }

  if (txJob.active && !transmitting && !waitingForAck) {
    beginNextFragment();
  }
}

// ============================================================
// ACK TIMEOUT / RETRIES
// ============================================================

void updateAck() {
  if (waitingForAck) {
    if (millis() - ackWaitStart >= ACK_TIMEOUT) {
      waitingForAck = false;

      if (txJob.active) {
        if (txJob.retries < MAX_RETRIES) {
          txJob.retries++;
          Serial.print("RETRY frag ");
          Serial.print(txJob.fragIndex);
          Serial.print(" #");
          Serial.println(txJob.retries);
          beginNextFragment();
        } else {
          finishTxJobFailure();
        }
      }
    }

    return;
  }

  if ((ackState == ACK_OK || ackState == ACK_FAILED) &&
      millis() >= ackDisplayUntil) {
    ackState = ACK_NONE;
    updateLCD();
    updateOLED();
  }
}

// --- added: broadcast text auto-repeat timer ---

void updateBroadcastRepeat() {
  if (!broadcastRepeatPending) return;
  if (transmitting || txJob.active) return;
  if ((long)(millis() - broadcastRepeatDue) < 0) return;

  broadcastRepeatPending = false;
  startBroadcastRepeatTransfer();
}

// ============================================================
// MULTI-TAP
// ============================================================

void commitCharacter() {
  if (selectedKey == 0) return;

  uint8_t index = (selectedKey == '0') ? 9 : selectedKey - '1';

  if (messageLength < MAX_MESSAGE_LEN) {
    message[messageLength++] = multiTap[index][selectedIndex];
    message[messageLength] = '\0';
  }

  selectedKey = 0;
  selectedIndex = 0;

  updateLCD();
  updateOLED();
}

void handleNumber(char key) {
  uint8_t index = (key == '0') ? 9 : key - '1';

  if (selectedKey == key &&
      millis() - lastKeyTime < MULTITAP_TIME) {

    selectedIndex++;

    if (multiTap[index][selectedIndex] == '\0') {
      selectedIndex = 0;
    }

  } else {
    commitCharacter();
    selectedKey = key;
    selectedIndex = 0;
  }

  lastKeyTime = millis();

  updateLCD();
  updateOLED();
}

void updateMultiTap() {
  if (selectedKey != 0 &&
      millis() - lastKeyTime >= MULTITAP_TIME) {
    commitCharacter();
  }
}

void clearMessage() {
  messageLength = 0;
  message[0] = '\0';
  selectedKey = 0;
  selectedIndex = 0;

  updateLCD();
  updateOLED();
  beep(1800, 50);
}

void deleteCharacter() {
  commitCharacter();

  if (messageLength > 0) {
    messageLength--;
    message[messageLength] = '\0';
  }

  updateLCD();
  updateOLED();
  beep(1400, 40);
}

void addSpace() {
  commitCharacter();

  if (messageLength < MAX_MESSAGE_LEN) {
    message[messageLength++] = ' ';
    message[messageLength] = '\0';
  }

  updateLCD();
  updateOLED();
}

// ============================================================
// DESTINATION UI
// ============================================================

void resetDestinationSelection() {
  recipientCount = 0;
  destinationBroadcast = false;
  destinationSendLocation = false;
  destEntryLen = 0;
  destEntry[0] = '\0';
}

bool addRecipient(uint8_t id) {
  if (id == 0 || id == BROADCAST_ID) return false;
  if (id == deviceId) return false;

  for (uint8_t i = 0; i < recipientCount; i++) {
    if (recipients[i] == id) return true;
  }

  if (recipientCount >= MAX_RECIPIENTS) return false;

  recipients[recipientCount++] = id;
  return true;
}

void commitDestEntry() {
  if (destEntryLen == 0) return;

  int value = atoi(destEntry);

  if (value >= 1 && value <= 254 && value != deviceId) {
    if (addRecipient((uint8_t)value)) beep(2200, 30);
  }

  destEntryLen = 0;
  destEntry[0] = '\0';
  updateLCD();
  updateOLED();
}

// NOTE: startSelectedTransfers() is legacy/unused by the current keypad
// flow (DESTINATION_SCREEN's '#' calls startGroupTransfer() instead),
// but it's fixed here too in case anything still calls it, so text is
// never silently dropped.
void startSelectedTransfers() {
  commitDestEntry();

  if (destinationBroadcast) {
    if (destinationSendLocation) {
      if (messageLength > 0) {
        beep(300, 150);
        Serial.println("NOTE: text kept in buffer, only location sent");
      }
      startLocationTransferTo(BROADCAST_ID);
    } else if (messageLength > 0) {
      startTextTransferTo(BROADCAST_ID);
    }
    return;
  }

  if (recipientCount == 0) return;

  // For a group, start first recipient. The rest are chained
  // after successful completion.
  uint8_t first = recipients[0];

  if (destinationSendLocation) {
    startLocationTransferTo(first);
  } else {
    startTextTransferTo(first);
  }
}

void startNextRecipientTransfer() {
  // Called after a successful direct transfer if more recipients remain.
  // Determine which recipient was just completed by scanning against txJob
  // is impossible after clearTxJob, so we use a static queue index below.
}

// ============================================================
// GROUP TX QUEUE STATE
// ============================================================

void startGroupTransfer() {
  commitDestEntry();

  if (destinationBroadcast) {
    groupTxActive = false;

    if (destinationSendLocation) {
      if (messageLength > 0) {
        // Fixed: previously this silently discarded the typed message
        // with no feedback. It's still kept in the buffer (so it isn't
        // lost), but now the operator is clearly told it wasn't sent.
        beep(300, 150);
        Serial.println("NOTE: text kept in buffer, only location broadcast sent");
      }
      startLocationTransferTo(BROADCAST_ID);
    } else if (messageLength > 0) {
      startTextTransferTo(BROADCAST_ID);
    }

    return;
  }

  if (recipientCount == 0) return;

  groupTxIndex = 0;
  groupTxActive = true;

  for (uint8_t i = 0; i < recipientCount; i++) {
    groupResults[i] = GROUP_RESULT_PENDING;
  }

  uint8_t dest = recipients[groupTxIndex];

  if (destinationSendLocation) {
    startLocationTransferTo(dest);
  } else {
    startTextTransferTo(dest);
  }
}

void continueGroupTransfer() {
  if (!groupTxActive) return;

  groupTxIndex++;

  if (groupTxIndex >= recipientCount) {
    groupTxActive = false;

    uint8_t okCount = 0, failCount = 0;
    for (uint8_t i = 0; i < recipientCount; i++) {
      if (groupResults[i] == GROUP_RESULT_OK) okCount++;
      else if (groupResults[i] == GROUP_RESULT_FAIL) failCount++;
    }

    Serial.print("GROUP SEND COMPLETE: ");
    Serial.print(okCount);
    Serial.print(" OK, ");
    Serial.print(failCount);
    Serial.println(" FAILED");

    if (failCount > 0) {
      beep(400, 300); // distinct tone: at least one recipient failed
    }

    return;
  }

  uint8_t dest = recipients[groupTxIndex];

  if (destinationSendLocation) {
    startLocationTransferTo(dest);
  } else {
    startTextTransferTo(dest);
  }
}

// ============================================================
// INBOX
// ============================================================

void pushInboxMessage(
  const char *text,
  int rssi,
  float snr,
  uint8_t senderId,
  uint8_t type
) {
  uint8_t shiftCount =
    (inboxCount < MAX_INBOX) ? inboxCount : MAX_INBOX - 1;

  for (uint8_t i = shiftCount; i > 0; i--) {
    inbox[i] = inbox[i - 1];
  }

  strncpy(inbox[0].text, text, MAX_MESSAGE_LEN);
  inbox[0].text[MAX_MESSAGE_LEN] = '\0';
  inbox[0].rssi = rssi;
  inbox[0].snr = snr;
  inbox[0].timestamp = gpsEpoch();
  if (inbox[0].timestamp == 0)
    inbox[0].timestamp = millis();

  inbox[0].senderId = senderId;
  inbox[0].type = type;

  if (inboxCount < MAX_INBOX) inboxCount++;

  if (unreadCount < 255) unreadCount++;

  inboxSavePending = true;
  inboxSaveDue = millis() + INBOX_SAVE_DELAY;
}

void updateInboxStorage() {
  if (inboxSavePending && (long)(millis() - inboxSaveDue) >= 0) {
    saveInbox();
    inboxSavePending = false;
  }
}

// ============================================================
// RX REASSEMBLY (pool of slots, fixes cross-talk between senders)
// ============================================================

void resetRxSlot(uint8_t i) {
  memset(&rxSlots[i], 0, sizeof(RxAssembly));
}

void resetAllRxSlots() {
  for (uint8_t i = 0; i < MAX_RX_SLOTS; i++) resetRxSlot(i);
}

int findRxSlot(uint8_t sender, uint8_t msgId, uint8_t fragCount) {
  for (uint8_t i = 0; i < MAX_RX_SLOTS; i++) {
    if (rxSlots[i].active &&
        rxSlots[i].sender == sender &&
        rxSlots[i].msgId == msgId &&
        rxSlots[i].fragCount == fragCount) {
      return i;
    }
  }
  return -1;
}

int allocateRxSlot(
  uint8_t sender,
  uint8_t msgId,
  uint8_t type,
  uint8_t fragCount,
  uint16_t totalLen
) {
  // Prefer an empty slot.
  for (uint8_t i = 0; i < MAX_RX_SLOTS; i++) {
    if (!rxSlots[i].active) {
      resetRxSlot(i);
      rxSlots[i].active = true;
      rxSlots[i].sender = sender;
      rxSlots[i].msgId = msgId;
      rxSlots[i].type = type;
      rxSlots[i].fragCount = fragCount;
      rxSlots[i].totalLen = totalLen;
      rxSlots[i].receivedMask = 0;
      rxSlots[i].lastFragmentMillis = millis();
      return i;
    }
  }

  // All slots busy: evict the least-recently-updated reassembly.
  uint8_t oldest = 0;
  unsigned long oldestTime = rxSlots[0].lastFragmentMillis;
  for (uint8_t i = 1; i < MAX_RX_SLOTS; i++) {
    if (rxSlots[i].lastFragmentMillis < oldestTime) {
      oldestTime = rxSlots[i].lastFragmentMillis;
      oldest = i;
    }
  }

  Serial.println("RX SLOTS FULL - evicting oldest in-progress message");

  resetRxSlot(oldest);
  rxSlots[oldest].active = true;
  rxSlots[oldest].sender = sender;
  rxSlots[oldest].msgId = msgId;
  rxSlots[oldest].type = type;
  rxSlots[oldest].fragCount = fragCount;
  rxSlots[oldest].totalLen = totalLen;
  rxSlots[oldest].receivedMask = 0;
  rxSlots[oldest].lastFragmentMillis = millis();
  return oldest;
}

bool allFragmentsReceivedSlot(int idx) {
  if (idx < 0 || !rxSlots[idx].active) return false;

  for (uint8_t i = 0; i < rxSlots[idx].fragCount; i++) {
    if (!(rxSlots[idx].receivedMask & (1UL << i))) return false;
  }

  return true;
}

void completeReceivedDataSlot(int idx) {
  rxSlots[idx].text[rxSlots[idx].totalLen] = '\0';

  Serial.print("RX COMPLETE FROM #");
  Serial.print(rxSlots[idx].sender);
  Serial.print(": ");
  Serial.println(rxSlots[idx].text);

  // Base-station bridge: emit a machine-readable event for the laptop.
  // Human debug output remains above, while dashboard software listens for
  // lines beginning with @RANGER|.
  if (IS_BASE_NODE) {
    Serial.print("@RANGER|RXMSG|");
    Serial.print(rxSlots[idx].sender);
    Serial.print("|");
    Serial.print(rxSlots[idx].msgId);
    Serial.print("|");
    Serial.print(rxSlots[idx].type);
    Serial.print("|");
    Serial.println(rxSlots[idx].text);
  }

  pushInboxMessage(
    rxSlots[idx].text,
    lastRSSI,
    lastSNR,
    rxSlots[idx].sender,
    rxSlots[idx].type
  );

  screen = INBOX_SCREEN;
  inboxViewIndex = 0;

  wakeDisplays();
  updateLCD();
  updateOLED();

  beep(1800, 100);

  resetRxSlot(idx);
}

void processMetadataPacket(
  uint8_t type,
  uint8_t sender,
  const uint8_t *plain,
  uint8_t plainLen
) {
  if (plainLen < 22) return;

  uint8_t metaFlags = plain[0];
  bool hasGPS = metaFlags & 0x01;
  bool remoteSOS = metaFlags & 0x02;

  double lat = 0.0;
  double lon = 0.0;
  memcpy(&lat, plain + 1, sizeof(double));
  memcpy(&lon, plain + 1 + sizeof(double), sizeof(double));

  uint8_t remoteBattery = plain[17];

  updateNodeFromPacket(
    sender,
    hasGPS,
    lat,
    lon,
    remoteBattery,
    remoteSOS,
    lastRSSI,
    lastSNR
  );

  if (IS_BASE_NODE) {
    Serial.print("@RANGER|NODE|");
    Serial.print(sender);
    Serial.print("|");
    Serial.print(remoteBattery);
    Serial.print("|");
    Serial.print(lastRSSI);
    Serial.print("|");
    Serial.print(lastSNR, 1);
    Serial.print("|");
    Serial.print(hasGPS ? 1 : 0);
    Serial.print("|");
    Serial.print(lat, 6);
    Serial.print("|");
    Serial.print(lon, 6);
    Serial.print("|");
    Serial.println(remoteSOS ? 1 : 0);
  }

  if (type == TYPE_LOCATION) {
    screen = NETWORK_SCREEN;
    networkViewIndex = 0;

    Serial.print("LOCATION FROM #");
    Serial.print(sender);
    Serial.print(" LAT=");
    Serial.print(lat, 6);
    Serial.print(" LON=");
    Serial.println(lon, 6);

    // --- added: distance + direction to the sending node ---
    int idx = findNode(sender);
    if (idx >= 0 && nodes[idx].hasDistance) {
      Serial.print("DISTANCE: ");
      Serial.print(nodes[idx].distanceKm, 2);
      Serial.print(" km  BEARING: ");
      Serial.print(nodes[idx].bearingDeg, 0);
      Serial.print(" deg (");
      Serial.print(compassDirection(nodes[idx].bearingDeg));
      Serial.println(")");
    } else {
      Serial.println("DISTANCE: unknown (no GPS fix of our own yet)");
    }

    wakeDisplays();
    updateLCD();
    updateOLED();
    beep(1800, 80);

    return;
  }

  if (type == TYPE_SOS) {
    screen = NODE_DETAIL_SCREEN;
    int idx = findNode(sender);
    if (idx >= 0) nodeDetailIndex = idx;

    Serial.print("!!! SOS FROM #");
    Serial.print(sender);
    Serial.println(" !!!");

    wakeDisplays();
    updateLCD();
    updateOLED();

    // Three short warning beeps.
    beep(3000, 120);
    return;
  }

  if (type == TYPE_SOS_CLEAR) {
    // Defense in depth: updateNodeFromPacket() above already set this
    // from metaFlags (remoteSOS is false in a clear packet), but make
    // it explicit here too rather than relying solely on that shared
    // path -- this is the fix for bug report #1.
    int idx = findNode(sender);
    if (idx >= 0) nodes[idx].sos = false;

    Serial.print("SOS CLEAR FROM #");
    Serial.println(sender);

    wakeDisplays();
    updateLCD();
    updateOLED();
    beep(1800, 100);
    return;
  }

  if (type == TYPE_HEARTBEAT) {
    updateOLED();
    if (screen == NETWORK_SCREEN || screen == NODE_DETAIL_SCREEN)
      updateLCD();
  }
}

// ============================================================
// RECEIVE LORA
// ============================================================

void receiveMessage() {
  if (!loraOK) return;

  // We allow ACK packets while our radio is otherwise idle.
  // Do not receive application packets while transmitting.
  if (transmitting) return;

  int packetSize = LoRa.parsePacket();
  if (!packetSize) return;

  uint8_t packet[255];
  int len = 0;

  while (LoRa.available() && len < 255) {
    packet[len++] = (uint8_t)LoRa.read();
  }

  if (len < 2) return;

  lastRSSI = LoRa.packetRssi();
  lastSNR = LoRa.packetSnr();

  uint8_t version = packet[0];
  uint8_t type = packet[1];

  if (version != PROTOCOL_VERSION) return;

  // ---------------- ACK ----------------
  if (type == TYPE_ACK) {
    // ACKs are six plain bytes (see sendAck()/ACK_PACKET_LEN).
    if (len != ACK_PACKET_LEN) return;

    uint8_t sender = packet[2];
    uint8_t dest = packet[3];
    uint8_t msgId = packet[4];
    uint8_t frag = packet[5];

    if (dest != deviceId) return;

    if (txJob.active &&
        waitingForAck &&
        sender == awaitingAckSender &&
        msgId == awaitingAckMsgId &&
        frag == awaitingAckFrag) {

      waitingForAck = false;
      ackState = ACK_OK;

      Serial.print("ACK #");
      Serial.print(sender);
      Serial.print(" msg=");
      Serial.print(msgId);
      Serial.print(" frag=");
      Serial.println(frag);

      txJob.retries = 0;
      txJob.fragIndex++;

      if (txJob.fragIndex >= txJob.fragCount) {
        bool wasGroup = groupTxActive;
        finishTxJobSuccess();

        if (wasGroup) {
          // Start the next destination after the success indication.
          continueGroupTransfer();
        }
      } else {
        beginNextFragment();
      }

      wakeDisplays();
      updateLCD();
      updateOLED();
    }

    return;
  }

  // ---------------- DATA / LOCATION / SOS / HEARTBEAT ----------------
  if (len < DATA_HEADER_LEN + NONCE_LEN)
    return;

  uint8_t sender = packet[2];
  uint8_t dest = packet[3];
  uint8_t msgId = packet[4];
  uint8_t fragIndex = packet[5];
  uint8_t fragCount = packet[6];
  uint16_t totalLen = packet[7] | ((uint16_t)packet[8] << 8);
  uint8_t plainLen = packet[9];
  uint8_t flags = packet[10];

  if (sender == deviceId) return;
  if (dest != deviceId && dest != BROADCAST_ID) return;

  if (fragCount == 0 || fragCount > MAX_FRAGMENTS) return;
  if (fragIndex >= fragCount) return;
  if (plainLen > 100) return;

  // Strict length validation prevents malformed packets from being
  // interpreted as valid application data.
  uint16_t expectedLen =
    DATA_HEADER_LEN + NONCE_LEN + plainLen;
  if (len != expectedLen) return;

  // Text-bearing packet types (DATA and the AI/status variants added
  // this revision) must carry a real application length. Fixed this
  // revision: this check -- and the two below it -- only fired for
  // TYPE_DATA, so AI_REQUEST/AI_RESPONSE/STATUS packets fell through
  // every branch after decryption and were silently discarded; the
  // AI request path was wired up on the laptop and keypad-UI ends but
  // never actually worked over the air.
  bool isTextType = (type == TYPE_DATA || type == TYPE_AI_REQUEST ||
                      type == TYPE_AI_RESPONSE || type == TYPE_STATUS);

  if (isTextType) {
    if (totalLen == 0 || totalLen > MAX_MESSAGE_LEN) return;
    if (plainLen == 0 || plainLen > FRAGMENT_PLAIN_LEN) return;

    uint16_t offset = (uint16_t)fragIndex * FRAGMENT_PLAIN_LEN;
    if (offset >= totalLen) return;

    uint16_t expectedPlain = totalLen - offset;
    if (expectedPlain > FRAGMENT_PLAIN_LEN) expectedPlain = FRAGMENT_PLAIN_LEN;
    if (plainLen != expectedPlain) return;
  }

  const uint8_t *nonce = packet + DATA_HEADER_LEN;
  const uint8_t *cipher = nonce + NONCE_LEN;

  uint8_t plain[100];

  if (!(flags & FLAG_ENCRYPTED)) return;

  xorCrypt(cipher, plainLen, nonce, plain);

  // --- added: reject exact packet replays ---
  if (isReplayNonce(sender, nonce)) {
    Serial.println("REPLAY DETECTED - PACKET REJECTED");
    return;
  }
  rememberNonce(sender, nonce);

  // Every authenticated text-bearing packet counts as communication.
  // Preserve the last known GPS/battery/SOS values.
  if (isTextType) {
    int ni = ensureNode(sender);
    if (ni >= 0) {
      nodes[ni].rssi = lastRSSI;
      nodes[ni].snr = lastSNR;
      nodes[ni].lastSeenMillis = millis();

      uint32_t ep = gpsEpoch();
      if (ep != 0) {
        nodes[ni].lastSeenEpoch = ep;
        nodes[ni].lastHour = gps.time.hour();
        nodes[ni].lastMinute = gps.time.minute();
        nodes[ni].lastSecond = gps.time.second();
      }

      nodesDirty = true;
    }
  }

  // Update node table for every valid authenticated metadata packet.
  // Fix (bug report #1): TYPE_SOS_CLEAR belongs in this list. It was
  // defined but never dispatched anywhere, so even a correctly-sent
  // clear packet was silently ignored on arrival.
  if (type == TYPE_LOCATION ||
      type == TYPE_SOS ||
      type == TYPE_SOS_CLEAR ||
      type == TYPE_HEARTBEAT) {

    processMetadataPacket(type, sender, plain, plainLen);

  } else if (isTextType) {

    // Fix (bug report #2): broadcast text is retransmitted a few times
    // (see updateBroadcastRepeat()) since it's never ACKed. Once a
    // message has been fully reassembled and delivered to the inbox,
    // its rx slot is freed, so a later repeat with the same sender+msgId
    // would otherwise look like a brand-new message and be delivered
    // again. Recognize "already delivered" and drop the repeat here.
    if (isRecentlyCompleted(sender, msgId, type)) {
      // Duplicate of a message we already fully received -- ignore it,
      // but still ACK below if it happened to be unicast.
    } else {
      int slot = findRxSlot(sender, msgId, fragCount);
      if (slot < 0) {
        slot = allocateRxSlot(sender, msgId, type, fragCount, totalLen);
      }

      uint16_t offset = fragIndex * FRAGMENT_PLAIN_LEN;

      if (offset + plainLen <= MAX_MESSAGE_LEN) {
        // Only copy a fragment once.
        if (!(rxSlots[slot].receivedMask & (1UL << fragIndex))) {
          memcpy(rxSlots[slot].text + offset, plain, plainLen);
          rxSlots[slot].receivedMask |= (1UL << fragIndex);
          rxSlots[slot].lastFragmentMillis = millis();
        }

        if (allFragmentsReceivedSlot(slot)) {
          rememberCompleted(sender, msgId, type);
          completeReceivedDataSlot(slot);
        } else {
          wakeDisplays();
          updateOLED();
        }
      }
    }
  }

  // ACK direct/unicast packets, including every fragment.
  if (dest == deviceId) {
    sendAck(sender, msgId, fragIndex);
  }

  lastRxSenderId = sender;
  lastRxMsgId = msgId;
  lastRxFrag = fragIndex;
}

// ============================================================
// HEARTBEAT
// ============================================================

unsigned long lastHeartbeat = 0;

void sendHeartbeat() {
  if (!loraOK || transmitting || waitingForAck) return;

  // Heartbeat is broadcast and intentionally has no ACK.
  clearTxJob();

  txJob.active = true;
  txJob.type = TYPE_HEARTBEAT;
  txJob.dest = BROADCAST_ID;
  txJob.msgId = ++nextMsgId;
  if (nextMsgId == 0) nextMsgId = 1;

  txJob.fragCount = 1;
  txJob.fragIndex = 0;
  txJob.totalLen = 0;
  txJob.retries = 0;

  txJob.gpsValid = getOwnPosition(txJob.lat, txJob.lon);
  txJob.battery = batteryPercent;
  txJob.sos = sosActive;

  beginNextFragment();
}

void updateHeartbeat() {
  if (millis() - lastHeartbeat >= HEARTBEAT_INTERVAL) {
    lastHeartbeat = millis();

    if (!sosActive) {
      sendHeartbeat();
    }
  }
}

// ============================================================
// SOS
// ============================================================

void sendSOSBroadcast() {
  if (!loraOK || transmitting || waitingForAck) return;

  clearTxJob();

  txJob.active = true;
  txJob.type = TYPE_SOS;
  txJob.dest = BROADCAST_ID;
  txJob.msgId = ++nextMsgId;
  if (nextMsgId == 0) nextMsgId = 1;

  txJob.fragCount = 1;
  txJob.fragIndex = 0;
  txJob.totalLen = 0;
  txJob.retries = 0;

  txJob.gpsValid = getOwnPosition(txJob.lat, txJob.lon);
  txJob.battery = batteryPercent;
  txJob.sos = true;

  beginNextFragment();

  Serial.println("!!! SOS BROADCAST !!!");
}

void sendSOSClear() {
  if (!loraOK || transmitting || waitingForAck) return;

  clearTxJob();

  txJob.active = true;
  txJob.type = TYPE_SOS_CLEAR;
  txJob.dest = BROADCAST_ID;
  txJob.msgId = ++nextMsgId;
  if (nextMsgId == 0) nextMsgId = 1;

  txJob.fragCount = 1;
  txJob.fragIndex = 0;
  txJob.totalLen = 0;
  txJob.retries = 0;

  txJob.gpsValid = getOwnPosition(txJob.lat, txJob.lon);
  txJob.battery = batteryPercent;
  txJob.sos = false;   // this IS the "I'm no longer in SOS" packet

  beginNextFragment();

  Serial.println("SOS CLEAR BROADCAST");
}

// Drives the SOS_CLEAR repeat burst from loop(). Broadcast has no ACK,
// so -- exactly like the SOS broadcast itself -- we send it a few times
// a short distance apart rather than trusting a single radio shot.
void updateSOSClearRepeat() {
  if (!sosClearPending) return;
  if (transmitting || waitingForAck || txJob.active) return;
  if ((long)(millis() - sosClearRepeatDue) < 0) return;

  sendSOSClear();

  if (sosClearRepeatsLeft > 0) {
    sosClearRepeatsLeft--;
    sosClearRepeatDue = millis() + SOS_CLEAR_REPEAT_DELAY_MS;
  } else {
    sosClearPending = false;
  }
}

void setSOS(bool active) {
  if (sosActive == active) return;

  sosActive = active;

  Serial.print("SOS STATUS: ");
  Serial.println(sosActive ? "ACTIVE" : "NORMAL");

  wakeDisplays();
  updateLCD();
  updateOLED();

  if (sosActive) {
    beep(3000, 250);
    lastSOSRepeat = 0;
    sosClearPending = false;   // cancel any clear burst still in flight
  } else {
    beep(1500, 80);

    // Fix (bug report #1): tell the rest of the network we're no longer
    // in SOS. Without this, other nodes only found out once *we* sent
    // our next heartbeat -- which could be up to HEARTBEAT_INTERVAL
    // late, or never, if that one broadcast got lost.
    sosClearRepeatsLeft = SOS_CLEAR_REPEATS - 1;
    sosClearRepeatDue = millis();
    sosClearPending = true;
  }
}

void updateSOSButton() {
  bool state = digitalRead(SOS_BUTTON_PIN);

  if (state != lastSOSButton &&
      millis() - lastSOSChange > 60) {

    lastSOSChange = millis();
    lastSOSButton = state;

    if (state == LOW) {
      setSOS(!sosActive);
    }
  }

  if (sosActive &&
      millis() - lastSOSRepeat >= SOS_REPEAT_INTERVAL) {

    lastSOSRepeat = millis();

    if (!transmitting && !waitingForAck) {
      sendSOSBroadcast();
    }
  }
}

// ============================================================
// GPS
// ============================================================

void updateGPS() {
  while (GPSserial.available() > 0) {
    char c = (char)GPSserial.read();

    gpsDataSeen = true;
    lastGPSByteTime = millis();

    bool sentenceComplete = gps.encode(c);

    if (c == '\n') {
      gpsLine[gpsLinePos] = '\0';

      if (gpsLinePos > 0) {
        Serial.print("GPS: ");
        Serial.println(gpsLine);
      }

      gpsLinePos = 0;

    } else if (c != '\r') {

      if (gpsLinePos < sizeof(gpsLine) - 1) {
        gpsLine[gpsLinePos++] = c;
      } else {
        gpsLinePos = 0;
      }
    }

    if (sentenceComplete && gps.location.isUpdated()) {
      updateOLED();

      if (screen == GPS_SCREEN) updateLCD();
    }
  }

  if (gpsDataSeen &&
      millis() - lastGPSByteTime >= 3000) {
    gpsDataSeen = false;
    updateOLED();
  }

  if (millis() - lastGPSStatusUpdate >= 1000) {
    lastGPSStatusUpdate = millis();

    updateOLED();

    if (screen == GPS_SCREEN) updateLCD();
  }
}

// ============================================================
// BATTERY
// ============================================================

void updateBattery() {
  if (millis() - lastBatteryRead < BATTERY_INTERVAL) return;

  // Fix (fluctuating battery %, cause 1 of 3): LoRa TX draws a large,
  // brief current spike that sags the supply rail. Sampling mid-transmit
  // reads a temporarily-lower voltage and makes the % visibly dip and
  // recover on every send. Just wait for the radio to go idle again --
  // this only ever delays a reading by well under a second.
  if (transmitting) return;

  lastBatteryRead = millis();

  // Fix (cause 2 of 3): 32 raw samples instead of 16, with the 6 highest
  // and 6 lowest thrown out before averaging (a trimmed mean). This
  // rejects one-off ADC noise spikes far better than a plain average,
  // without needing extra libraries or ADC calibration data.
  const int SAMPLES = 32;
  const int TRIM = 6;
  uint16_t raw[SAMPLES];

  for (int i = 0; i < SAMPLES; i++) {
    raw[i] = analogRead(BATTERY_ADC);
  }

  // Small array, simple insertion sort is plenty fast here.
  for (int i = 1; i < SAMPLES; i++) {
    uint16_t v = raw[i];
    int j = i - 1;
    while (j >= 0 && raw[j] > v) {
      raw[j + 1] = raw[j];
      j--;
    }
    raw[j + 1] = v;
  }

  uint32_t sum = 0;
  for (int i = TRIM; i < SAMPLES - TRIM; i++) sum += raw[i];
  float averageADC = (float)sum / (float)(SAMPLES - 2 * TRIM);

  float adcVoltage = averageADC * 3.3f / 4095.0f;

  float instantVoltage =
    adcVoltage *
    ((BATTERY_TOP_RESISTOR + BATTERY_BOTTOM_RESISTOR) /
     BATTERY_BOTTOM_RESISTOR);

  instantVoltage *= BATTERY_CALIBRATION;

  // Fix (cause 3 of 3): blend into a slow-moving exponential filter
  // instead of displaying each 1-second reading directly. alpha=0.15
  // gives roughly a 6-7 second time constant -- long enough to iron out
  // sample-to-sample noise, short enough to still track a real battery
  // sagging or a pack swap within a few seconds.
  const float ALPHA = 0.15f;
  if (!batteryFilterSeeded) {
    batteryVoltageFiltered = instantVoltage;   // avoid a slow ramp-up from 0 at boot
    batteryFilterSeeded = true;
  } else {
    batteryVoltageFiltered =
      (ALPHA * instantVoltage) + ((1.0f - ALPHA) * batteryVoltageFiltered);
  }

  batteryVoltage = batteryVoltageFiltered;
  batteryPercent = calculateBatteryPercent(batteryVoltage);

  if (screen == BATTERY_SCREEN) updateLCD();
  updateOLED();
}

// ============================================================
// LCD UI
// ============================================================

void drawMessageLCD() {
  lcd.setCursor(0, 0);

  if (composeModeAI && messageLength == 0) {
    printLCDLine("AI QUESTION");
    lcd.setCursor(0, 1);
    printLCDLine("Type then #SEND");
    return;
  }

  if (messageLength <= 16) {
    lcd.print(message);
    for (uint16_t i = messageLength; i < 16; i++) lcd.print(' ');
  } else {
    lcd.print(message + messageLength - 16);
  }

  lcd.setCursor(0, 1);

  if (sosActive) {
    printLCDLine("!!! SOS ACTIVE");
    return;
  }

  if (transmitting) {
    printLCDLine("TX IN PROGRESS");
    return;
  }

  if (waitingForAck) {
    char b[17];
    snprintf(b, sizeof(b), "ACK F%d/%d",
             txJob.fragIndex + 1, txJob.fragCount);
    printLCDLine(b);
    return;
  }

  if (selectedKey != 0) {
    uint8_t index =
      (selectedKey == '0') ? 9 : selectedKey - '1';

    lcd.print("SEL:");
    lcd.print(multiTap[index][selectedIndex]);
    lcd.print(" C:CLR");
  } else if (ackState == ACK_OK &&
             millis() < ackDisplayUntil) {
    printLCDLine("DELIVERED OK");
  } else if (ackState == ACK_FAILED &&
             millis() < ackDisplayUntil) {
    printLCDLine("DELIVERY FAILED");
  } else {
    printLCDLine("#SEND  D:MENU");
  }
}

void drawInboxLCD() {
  lcd.setCursor(0, 0);

  if (inboxCount == 0) {
    printLCDLine("INBOX EMPTY");
    lcd.setCursor(0, 1);
    printLCDLine("D:MENU");
    return;
  }

  char header[17];
  snprintf(header, sizeof(header),
           "%d/%d FROM#%d",
           inboxViewIndex + 1,
           inboxCount,
           inbox[inboxViewIndex].senderId);

  printLCDLine(header);

  lcd.setCursor(0, 1);

  uint16_t len =
    strlen(inbox[inboxViewIndex].text);

  if (len <= 16) {
    lcd.print(inbox[inboxViewIndex].text);
    for (uint16_t i = len; i < 16; i++) lcd.print(' ');
  } else {
    uint16_t offset =
      (millis() / 400) % (len - 15);
    lcd.print(inbox[inboxViewIndex].text + offset);
  }
}

void drawGPSLCD() {
  if (IS_BASE_NODE) {
    // No GPS module is installed on the base -- show the manually
    // entered position instead (see BASE_MANUAL_LAT/LON), or say
    // plainly that none has been set yet.
    lcd.setCursor(0, 0);
    if (baseGPSValid) {
      char b[17];
      snprintf(b, sizeof(b), "LA:%.5f", baseLat);
      printLCDLine(b);
    } else {
      printLCDLine("BASE: NO GPS");
    }
    lcd.setCursor(0, 1);
    if (baseGPSValid) {
      char b[17];
      snprintf(b, sizeof(b), "LO:%.5f (MANUAL)", baseLon);
      printLCDLine(b);
    } else {
      printLCDLine("SET BASE_MANUAL_*");
    }
    return;
  }

  lcd.setCursor(0, 0);

  if (gps.location.isValid()) {
    char b[17];
    snprintf(b, sizeof(b), "LA:%.5f",
             gps.location.lat());
    printLCDLine(b);
  } else {
    printLCDLine("GPS: NO FIX");
  }

  lcd.setCursor(0, 1);

  if (gps.location.isValid()) {
    char b[17];
    snprintf(b, sizeof(b), "LO:%.5f",
             gps.location.lng());
    printLCDLine(b);
  } else if (gpsDataSeen) {
    char b[17];
    snprintf(b, sizeof(b), "SATS:%d SEARCH",
             (int)gps.satellites.value());
    printLCDLine(b);
  } else {
    printLCDLine("NO GPS DATA");
  }
}

void drawBatteryLCD() {
  lcd.setCursor(0, 0);
  printLCDLine("BATTERY STATUS");

  lcd.setCursor(0, 1);

  char b[17];
  snprintf(b, sizeof(b), "%.2fV %d%%",
           batteryVoltage,
           batteryPercent);

  printLCDLine(b);
}

void drawStatusLCD() {
  lcd.setCursor(0, 0);

  char b0[17];
  snprintf(b0, sizeof(b0),
           "ID:%d %s",
           deviceId,
           loraOK ? (transmitting ? "TX" : "READY") : "ERR");

  printLCDLine(b0);

  lcd.setCursor(0, 1);

  char b1[17];

  if (lastRSSI != 0) {
    snprintf(b1, sizeof(b1),
             "R:%d S:%.1f",
             lastRSSI,
             lastSNR);
  } else {
    snprintf(b1, sizeof(b1), "NO SIGNAL");
  }

  printLCDLine(b1);
}

void drawMenuLCD() {
  lcd.setCursor(0, 0);
  printLCDLine("1MSG 2GPS 3BAT");

  lcd.setCursor(0, 1);
  printLCDLine("4STA 5BOX 6SET");
}

void drawSettingsLCD() {
  lcd.setCursor(0, 0);
  printLCDLine("SET ID *DEL #OK");

  lcd.setCursor(0, 1);

  char b[17];
  snprintf(b, sizeof(b), "NEW:%s C:%d",
           idEditBuffer,
           deviceId);

  printLCDLine(b);
}

void drawNetworkLCD() {
  lcd.setCursor(0, 0);

  int used = 0;
  for (int i = 0; i < MAX_NODES; i++) {
    if (nodes[i].used) used++;
  }

  char b0[17];
  snprintf(b0, sizeof(b0),
           "NETWORK NODES:%d", used);
  printLCDLine(b0);

  lcd.setCursor(0, 1);

  if (used == 0) {
    printLCDLine("NO NODES YET");
    return;
  }

  int seen = -1;
  for (int i = 0; i < MAX_NODES; i++) {
    if (nodes[i].used) {
      seen++;
      if (seen == networkViewIndex) {
        char b1[17];
        snprintf(b1, sizeof(b1),
                 "#%d %s %d%%",
                 nodes[i].id,
                 nodes[i].sos ? "SOS" : "OK",
                 nodes[i].battery);
        printLCDLine(b1);
        return;
      }
    }
  }

  networkViewIndex = 0;
}

void drawNodeDetailLCD() {
  lcd.setCursor(0, 0);

  if (nodeDetailIndex >= MAX_NODES ||
      !nodes[nodeDetailIndex].used) {
    printLCDLine("NO NODE");
    lcd.setCursor(0, 1);
    printLCDLine("B:BACK");
    return;
  }

  NodeInfo &n = nodes[nodeDetailIndex];

  if (nodeDetailPage == 0) {
    char b0[17];
    snprintf(b0, sizeof(b0), "#%d %s BAT:%d",
             n.id, n.sos ? "SOS" : "OK", n.battery);
    printLCDLine(b0);

    lcd.setCursor(0, 1);

    // --- feature: distance + compass direction to this node ---
    if (n.hasDistance) {
      char b1[17];
      snprintf(b1, sizeof(b1), "%.1fkm %s R%d",
               n.distanceKm, compassDirection(n.bearingDeg), n.rssi);
      printLCDLine(b1);
    } else {
      char b1[17];
      snprintf(b1, sizeof(b1), "R%d S%.1f", n.rssi, n.snr);
      printLCDLine(b1);
    }

  } else if (nodeDetailPage == 1) {
    char b0[17];
    if (n.gpsValid) {
      snprintf(b0, sizeof(b0), "LA %.5f", n.lat);
    } else {
      snprintf(b0, sizeof(b0), "GPS NO FIX");
    }
    printLCDLine(b0);

    lcd.setCursor(0, 1);

    if (n.gpsValid) {
      char b1[17];
      snprintf(b1, sizeof(b1), "LO %.5f", n.lon);
      printLCDLine(b1);
    } else {
      printLCDLine("B:BACK 2/8:PAGE");
    }

  } else {
    char b0[17];
    snprintf(b0, sizeof(b0), "LAST %02d:%02d:%02d",
             n.lastHour, n.lastMinute, n.lastSecond);
    printLCDLine(b0);

    lcd.setCursor(0, 1);
    char b1[17];
    if (n.hasDistance) {
      snprintf(b1, sizeof(b1), "BRG %.0f %s",
               n.bearingDeg, compassDirection(n.bearingDeg));
    } else {
      snprintf(b1, sizeof(b1), "R%d S%.1f %s",
               n.rssi, n.snr,
               (millis() - n.lastSeenMillis < NODE_STALE_MS)
                 ? "LIVE" : "OLD");
    }
    printLCDLine(b1);
  }
}

void drawDestinationLCD() {
  lcd.setCursor(0, 0);

  if (destinationBroadcast) {
    printLCDLine("TO: ALL");
  } else {
    char b[17] = "TO:";
    size_t used = 3;

    for (uint8_t i = 0; i < recipientCount; i++) {
      char x[5];
      snprintf(x, sizeof(x), "%d", recipients[i]);

      if (used + strlen(x) + 1 < 16) {
        b[used++] = '#';
        for (size_t j = 0; j < strlen(x); j++)
          b[used++] = x[j];
      }
    }

    b[used] = '\0';
    printLCDLine(b);
  }

  lcd.setCursor(0, 1);

  if (destinationSendLocation) {
    printLCDLine("GPS C=SEND");
  } else if (destEntryLen > 0) {
    char b[17];
    snprintf(b, sizeof(b), "ID:%s A:+ #SEND",
             destEntry);
    printLCDLine(b);
  } else {
    printLCDLine("ID A:+ 0:ALL");
  }
}

void refreshLCD() {
  if (!lcdOK || displaysAsleep || !lcdDirty) return;

  lcd.clear();

  switch (screen) {
    case MESSAGE_SCREEN:      drawMessageLCD(); break;
    case INBOX_SCREEN:        drawInboxLCD(); break;
    case GPS_SCREEN:          drawGPSLCD(); break;
    case BATTERY_SCREEN:      drawBatteryLCD(); break;
    case STATUS_SCREEN:       drawStatusLCD(); break;
    case SETTINGS_SCREEN:     drawSettingsLCD(); break;
    case NETWORK_SCREEN:      drawNetworkLCD(); break;
    case DESTINATION_SCREEN:  drawDestinationLCD(); break;
    case NODE_DETAIL_SCREEN:  drawNodeDetailLCD(); break;
    default:                  drawMenuLCD(); break;
  }

  lcdDirty = false;
}

// ============================================================
// OLED DASHBOARD
// ============================================================

void refreshOLED() {
  if (!oledOK || displaysAsleep || !oledDirty) return;

  oled.clearDisplay();
  oled.setTextSize(1);
  oled.setTextColor(SH110X_WHITE);

  oled.setCursor(0, 0);

  if (sosActive) {
    oled.print("!!! SOS ACTIVE !!!");
  } else {
    oled.print("FIELD NODE #");
    oled.print(deviceId);
  }

  oled.setCursor(0, 10);
  oled.print("--------------------");

  oled.setCursor(0, 20);
  oled.print("RADIO:");
  if (transmitting) oled.print("TX");
  else if (waitingForAck) oled.print("ACK");
  else if (loraOK) oled.print("READY");
  else oled.print("ERR");

  if (ackState == ACK_OK &&
      millis() < ackDisplayUntil) {
    oled.print(" OK");
  } else if (ackState == ACK_FAILED &&
             millis() < ackDisplayUntil) {
    oled.print(" FAIL");
  }

  oled.setCursor(0, 31);
  oled.print("RSSI:");
  if (lastRSSI != 0) {
    oled.print(lastRSSI);
    oled.print("dBm");
  } else {
    oled.print("--");
  }

  oled.setCursor(70, 31);
  oled.print("SNR:");
  if (lastRSSI != 0) {
    oled.print(lastSNR, 1);
  } else {
    oled.print("--");
  }

  oled.setCursor(0, 42);
  oled.print("GPS:");
  if (gps.location.isValid()) oled.print("FIX");
  else if (gpsDataSeen) oled.print("SEARCH");
  else oled.print("--");

  oled.setCursor(70, 42);
  oled.print("BAT:");
  oled.print(batteryPercent);
  oled.print("%");

  oled.setCursor(0, 53);
  if (IS_BASE_NODE) {
    oled.print("BASE NODES:");
    int count = 0;
    for (int i = 0; i < MAX_NODES; i++)
      if (nodes[i].used) count++;
    oled.print(count);
  } else {
    oled.print("NET:");
    int count = 0;
    for (int i = 0; i < MAX_NODES; i++)
      if (nodes[i].used) count++;
    oled.print(count);
    oled.print(" LAST:");
    if (lastRxSenderId != BROADCAST_ID)
      oled.print("#"), oled.print(lastRxSenderId);
    else
      oled.print("--");
  }

  oled.display();
  oledDirty = false;
}

// ============================================================
// KEYPAD HANDLER
// ============================================================

void handleKey(char key) {
  // Fixed: the keypad used to be completely frozen during any
  // transmit/ACK-wait. Now navigation and message editing always
  // work; only the two actions that actually START a new
  // transmission are gated on `busy`, with a low-beep instead of
  // silently doing nothing.
  bool busy = transmitting || waitingForAck;

  // ---------------- MENU ----------------
  if (screen == MENU_SCREEN) {
    switch (key) {
      case '1':
        screen = MESSAGE_SCREEN;
        break;

      case '2':
        screen = GPS_SCREEN;
        break;

      case '3':
        screen = BATTERY_SCREEN;
        break;

      case '4':
        screen = STATUS_SCREEN;
        break;

      case '5':
        screen = INBOX_SCREEN;
        inboxViewIndex = 0;
        unreadCount = 0;
        break;

      case '6':
        screen = SETTINGS_SCREEN;
        snprintf(idEditBuffer,
                 sizeof(idEditBuffer),
                 "%d",
                 deviceId);
        idEditLen = strlen(idEditBuffer);
        break;

      case '7':
        screen = NETWORK_SCREEN;
        networkViewIndex = 0;
        break;

      case '8':
        composeModeAI = true;
        clearMessage();
        screen = MESSAGE_SCREEN;
        break;

      case '9':
        // SOS toggle is never blocked -- it's an emergency control.
        setSOS(!sosActive);
        break;

      case 'A':
        // Quick GPS-to-base starts a transmission, so it's gated.
        if (busy) {
          beep(300, 80);
          break;
        }
        if (deviceId != BASE_NODE_ID) {
          resetDestinationSelection();
          destinationSendLocation = true;
          addRecipient(BASE_NODE_ID);
          startGroupTransfer();
        }
        break;

      case 'B':
        screen = MESSAGE_SCREEN;
        break;

      default:
        break;
    }

    updateLCD();
    updateOLED();
    return;
  }

  // ---------------- DESTINATION ----------------
  if (screen == DESTINATION_SCREEN) {
    if (key >= '0' && key <= '9') {
      if (key == '0' && destEntryLen == 0) {
        destinationBroadcast = true;
        recipientCount = 0;
        destEntryLen = 0;
        destEntry[0] = '\0';
        updateLCD();
        updateOLED();
        return;
      }

      if (!destinationBroadcast && destEntryLen < 3) {
        destEntry[destEntryLen++] = key;
        destEntry[destEntryLen] = '\0';
      }

      updateLCD();
      return;
    }

    if (key == 'A') {
      commitDestEntry();
      return;
    }

    if (key == 'C') {
      // C = location message.
      destinationSendLocation = true;
      updateLCD();
      updateOLED();
      return;
    }

    if (key == '*') {
      if (destEntryLen > 0) {
        destEntryLen--;
        destEntry[destEntryLen] = '\0';
      } else if (recipientCount > 0) {
        recipientCount--;
      }

      updateLCD();
      return;
    }

    if (key == '#') {
      // This is the actual "start sending" action -- gated on busy.
      if (busy) {
        beep(300, 80);
        return;
      }
      startGroupTransfer();
      return;
    }

    if (key == 'B') {
      resetDestinationSelection();
      screen = MESSAGE_SCREEN;
      updateLCD();
      return;
    }

    if (key == 'D') {
      resetDestinationSelection();
      screen = MENU_SCREEN;
      updateLCD();
      return;
    }

    return;
  }

  // ---------------- SETTINGS ----------------
  if (screen == SETTINGS_SCREEN) {
    if (key >= '0' && key <= '9') {
      if (idEditLen < 3) {
        idEditBuffer[idEditLen++] = key;
        idEditBuffer[idEditLen] = '\0';
      }

      updateLCD();
      return;
    }

    if (key == '*') {
      if (idEditLen > 0) {
        idEditLen--;
        idEditBuffer[idEditLen] = '\0';
      }

      updateLCD();
      return;
    }

    if (key == 'C') {
      snprintf(idEditBuffer,
               sizeof(idEditBuffer),
               "%d",
               deviceId);
      idEditLen = strlen(idEditBuffer);

      updateLCD();
      return;
    }

    if (key == '#') {
      int value = atoi(idEditBuffer);

      if (value < 1) value = 1;
      if (value > 253 && value != BASE_NODE_ID)
        value = 253;

      if (value == BROADCAST_ID)
        value = 253;

      deviceId = (uint8_t)value;
      saveDeviceId();

      Serial.print("DEVICE ID SAVED: ");
      Serial.println(deviceId);

      updateLCD();
      updateOLED();
      beep(2400, 80);
      return;
    }

    if (key == 'B') {
      screen = MESSAGE_SCREEN;
      updateLCD();
      return;
    }

    if (key == 'D') {
      screen = MENU_SCREEN;
      updateLCD();
      return;
    }

    return;
  }

  // ---------------- NETWORK ----------------
  if (screen == NETWORK_SCREEN) {
    if (key == '2') {
      int count = 0;
      for (int i = 0; i < MAX_NODES; i++)
        if (nodes[i].used) count++;

      if (count > 0)
        networkViewIndex =
          (networkViewIndex + 1) % count;

      updateLCD();
      return;
    }

    if (key == '8') {
      int count = 0;
      for (int i = 0; i < MAX_NODES; i++)
        if (nodes[i].used) count++;

      if (count > 0)
        networkViewIndex =
          (networkViewIndex + count - 1) % count;

      updateLCD();
      return;
    }

    if (key == '#') {
      int count = 0;
      for (int i = 0; i < MAX_NODES; i++) {
        if (nodes[i].used) {
          if (count == networkViewIndex) {
            nodeDetailIndex = i;
            nodeDetailPage = 0;
            screen = NODE_DETAIL_SCREEN;
            break;
          }
          count++;
        }
      }

      updateLCD();
      return;
    }

    if (key == 'B') {
      screen = MESSAGE_SCREEN;
      updateLCD();
      return;
    }

    if (key == 'D') {
      screen = MENU_SCREEN;
      updateLCD();
      return;
    }

    return;
  }

  // ---------------- NODE DETAIL ----------------
  if (screen == NODE_DETAIL_SCREEN) {
    if (key == '2' || key == '8') {
      nodeDetailPage = (nodeDetailPage + 1) % 3;
      updateLCD();
      return;
    }

    if (key == 'B') {
      screen = NETWORK_SCREEN;
      updateLCD();
      return;
    }

    if (key == 'D') {
      screen = MENU_SCREEN;
      updateLCD();
      return;
    }

    return;
  }

  // ---------------- READ-ONLY ----------------
  if (screen == GPS_SCREEN ||
      screen == BATTERY_SCREEN ||
      screen == STATUS_SCREEN) {

    if (key == 'B') {
      screen = MESSAGE_SCREEN;
      updateLCD();
      return;
    }

    if (key == 'D') {
      screen = MENU_SCREEN;
      updateLCD();
      return;
    }

    return;
  }

  // ---------------- INBOX ----------------
  if (screen == INBOX_SCREEN) {
    if (key == 'B') {
      screen = MESSAGE_SCREEN;
      updateLCD();
      return;
    }

    if (key == 'D') {
      screen = MENU_SCREEN;
      updateLCD();
      return;
    }

    if (key == '2' && inboxCount > 0) {
      inboxViewIndex =
        (inboxViewIndex + 1) % inboxCount;
      updateLCD();
      return;
    }

    if (key == '8' && inboxCount > 0) {
      inboxViewIndex =
        (inboxViewIndex + inboxCount - 1) %
        inboxCount;
      updateLCD();
      return;
    }

    if (key == 'C') {
      inboxCount = 0;
      inboxViewIndex = 0;
      unreadCount = 0;
      saveInbox();
      inboxSavePending = false;

      updateLCD();
      beep(1800, 50);
      return;
    }

    return;
  }

  // ---------------- MESSAGE ----------------

  if (screen == MESSAGE_SCREEN) {
    if (key >= '0' && key <= '9') {
      handleNumber(key);
      return;
    }

    if (key == 'A') {
      addSpace();
      return;
    }

    if (key == 'B') {
      commitCharacter();
      screen = MESSAGE_SCREEN;
      updateLCD();
      updateOLED();
      return;
    }

    if (key == 'C') {
      clearMessage();
      return;
    }

    if (key == 'D') {
      commitCharacter();
      screen = MENU_SCREEN;
      updateLCD();
      updateOLED();
      return;
    }

    if (key == '*') {
      deleteCharacter();
      return;
    }

    if (key == '#') {
      commitCharacter();

      if (messageLength > 0) {
        if (composeModeAI) {
          if (transmitting || waitingForAck) {
            beep(300, 80);
            return;
          }

          startTypedTextTransferTo(
            BASE_NODE_ID,
            TYPE_AI_REQUEST,
            message,
            messageLength
          );
          composeModeAI = false;
          messageLength = 0;
          message[0] = '\0';
          screen = MESSAGE_SCREEN;
          updateLCD();
          updateOLED();
        } else {
          resetDestinationSelection();
          screen = DESTINATION_SCREEN;
          updateLCD();
          updateOLED();
        }
      }
      return;
    }
  }
}

// ============================================================
// BASE POSITION
// ============================================================

void updateBasePosition() {
  if (!IS_BASE_NODE) return;

  // A manually-configured position (BASE_MANUAL_LAT/LON with
  // BASE_HAS_MANUAL_POSITION true) is an intentional, precise choice --
  // never let a GPS module quietly overwrite it if one happens to be
  // attached to the base too.
  if (BASE_HAS_MANUAL_POSITION) return;

  if (gps.location.isValid()) {
    baseLat = gps.location.lat();
    baseLon = gps.location.lng();
    baseGPSValid = true;
  }
}

// ============================================================
// NODE STALE STATUS
// ============================================================

void updateNodeStale() {
  // We don't erase nodes; we simply let the UI indicate old data.
  // A node remains in the table so field operators can see last-known data.
}


// ============================================================
// LAPTOP <-> BASE SERIAL BRIDGE (Phase 1)
// ============================================================
// Machine commands are single-line records:
//   RANGER|SEND|<dest>|<type>|<payload>
// type: MSG, AI_REQ, AI_RESP, STATUS
// The payload may contain spaces and most punctuation; only '|' is reserved.
// Base replies/events are prefixed with @RANGER| so the laptop can safely
// distinguish them from human debug messages.

char serialCmdBuffer[700];
uint16_t serialCmdLen = 0;

uint8_t parseSerialType(const char *s) {
  if (!strcmp(s, "MSG")) return TYPE_DATA;
  if (!strcmp(s, "AI_REQ")) return TYPE_AI_REQUEST;
  if (!strcmp(s, "AI_RESP")) return TYPE_AI_RESPONSE;
  if (!strcmp(s, "STATUS")) return TYPE_STATUS;
  return 0;
}

void emitSerialEvent(const char *event, const char *body) {
  Serial.print("@RANGER|");
  Serial.print(event);
  if (body && body[0]) {
    Serial.print("|");
    Serial.print(body);
  }
  Serial.println();
}

void handleSerialCommand(char *line) {
  if (!IS_BASE_NODE) return;
  if (strncmp(line, "RANGER|", 7) != 0) return;

  char *cmd = line + 7;
  char *p1 = strchr(cmd, '|');
  if (!p1) return;
  *p1 = '\0';

  if (!strcmp(cmd, "PING")) {
    emitSerialEvent("PONG", "BASE");
    return;
  }

  if (!strcmp(cmd, "GET_NODES")) {
    for (uint8_t i = 0; i < MAX_NODES; i++) {
      if (!nodes[i].used) continue;
      Serial.print("@RANGER|NODE|");
      Serial.print(nodes[i].id);
      Serial.print("|");
      Serial.print(nodes[i].battery);
      Serial.print("|");
      Serial.print(nodes[i].rssi);
      Serial.print("|");
      Serial.print(nodes[i].snr, 1);
      Serial.print("|");
      Serial.print(nodes[i].gpsValid ? 1 : 0);
      Serial.print("|");
      Serial.print(nodes[i].lat, 6);
      Serial.print("|");
      Serial.print(nodes[i].lon, 6);
      Serial.print("|");
      Serial.println(nodes[i].sos ? 1 : 0);
    }
    emitSerialEvent("NODES_END", "OK");
    return;
  }

  if (!strcmp(cmd, "SEND")) {
    char *p2 = strchr(p1 + 1, '|');
    if (!p2) return;
    *p2 = '\0';
    char *p3 = strchr(p2 + 1, '|');
    if (!p3) return;
    *p3 = '\0';

    int destInt = atoi(p1 + 1);
    uint8_t type = parseSerialType(p2 + 1);
    char *payload = p3 + 1;

    if (destInt < 1 || destInt > 255 || type == 0 || payload[0] == '\0') {
      emitSerialEvent("ERROR", "BAD_SEND");
      return;
    }

    // Fix (bug report #6): the keypad UI already refuses to let a node
    // message itself (`if (id == deviceId) return false;`); the serial
    // gateway had no equivalent guard, so a dashboard bug or stray
    // "RANGER|SEND|<base id>|..." could ask the base to send to itself.
    if ((uint8_t)destInt == deviceId) {
      emitSerialEvent("ERROR", "SELF_DEST");
      return;
    }

    if (transmitting || waitingForAck || txJob.active) {
      emitSerialEvent("BUSY", "RADIO");
      return;
    }

    uint16_t len = strlen(payload);
    if (len > MAX_MESSAGE_LEN) {
      emitSerialEvent("ERROR", "MESSAGE_TOO_LONG");
      return;
    }

    startTypedTextTransferTo((uint8_t)destInt, type, payload, len);
    Serial.print("@RANGER|QUEUED|");
    Serial.print(destInt);
    Serial.print("|");
    Serial.print(type);
    Serial.print("|");
    Serial.println(txJob.msgId);
    return;
  }

  emitSerialEvent("ERROR", "UNKNOWN_COMMAND");
}

void updateSerialBridge() {
  if (!IS_BASE_NODE) return;

  while (Serial.available() > 0) {
    char c = (char)Serial.read();

    if (c == '\r') continue;

    if (c == '\n') {
      serialCmdBuffer[serialCmdLen] = '\0';
      if (serialCmdLen > 0) handleSerialCommand(serialCmdBuffer);
      serialCmdLen = 0;
      continue;
    }

    if (serialCmdLen < sizeof(serialCmdBuffer) - 1) {
      serialCmdBuffer[serialCmdLen++] = c;
    } else {
      serialCmdLen = 0;
      emitSerialEvent("ERROR", "COMMAND_TOO_LONG");
    }
  }
}

// ============================================================
// SETUP
// ============================================================


// ==================== PHASE 2/3 CLEANUP NOTE ====================
//
// This file used to have a *second*, incomplete gateway implementation
// here (gatewaySendEvent/gatewayHeartbeat/gatewaySendReady/gatewaySplit/
// gatewaySendText/processGatewayCommand/serviceGatewaySerial). It has
// been removed as part of the Phase 3 firmware cleanup because it:
//
//   1. Referenced TYPE_AI_REQUEST/TYPE_AI_RESPONSE/TYPE_STATUS/
//      GW_PROTOCOL_VERSION/GW_HEARTBEAT_MS/NODE_ID/lastGatewayHeartbeat,
//      none of which were ever defined anywhere in this file -- the
//      firmware could not compile as long as this block existed.
//   2. Called enqueueText(), a function that was never defined.
//   3. Read nodes[i].batteryPercent/.lastRSSI/.lastSNR/.latitude/
//      .longitude/.online in its GET_NODES handler, none of which
//      exist on the real NodeInfo struct (which uses .battery/.rssi/
//      .snr/.lat/.lon/.sos instead) -- it was never actually tested
//      against the real node table.
//   4. Called serviceGatewaySerial() from loop(), which read Serial
//      byte-by-byte in direct competition with updateSerialBridge()
//      (also called from loop(), see below) -- whichever one drained
//      the input buffer first would silently starve the other.
//
// handleSerialCommand()/emitSerialEvent()/updateSerialBridge() below
// are the single, real implementation of the RANGER|.../@RANGER|...
// laptop gateway protocol now. See field_ai's README/protocol.py for
// the wire format this talks.
// ==================================================================

void setup() {
  Serial.begin(115200);

  loadSettings();
  loadInbox();
  loadNodes();          // fixed: node table now persists across reboots
  lastNodeSave = millis();

  resetAllRxSlots();
  clearTxJob();

  for (uint8_t i = 0; i < MAX_RECIPIENTS; i++) {
    groupResults[i] = GROUP_RESULT_PENDING;
  }
  memset(seenNonces, 0, sizeof(seenNonces));

  Wire.begin(I2C_SDA, I2C_SCL);
  Wire.setClock(100000);

  // Keypad expander: put it in the idle state (all pins high) and check
  // it actually ACKs so a missing/misaddressed board is visible on boot
  // rather than silently producing no key presses forever.
  Serial.println("Starting keypad expander...");
  if (keypadExpanderIdle()) {
    keypadExpanderOK = true;
    Serial.println("KEYPAD EXPANDER OK");
  } else {
    keypadExpanderOK = false;
    Serial.println("KEYPAD EXPANDER ERROR (check address/wiring)");
  }

  Serial.println();
  Serial.println("================================");
  Serial.println(" MULTINODE FIELD COMMUNICATION ");
  Serial.println("================================");

  GPSserial.begin(
    GPS_BAUD,
    SERIAL_8N1,
    GPS_RX,
    GPS_TX
  );
  if (IS_BASE_NODE) {
    // The base unit has no GPS module wired up (not purchased/installed).
    // Free GPIO16/17 for other use rather than leaving a UART listening
    // to nothing -- updateGPS()/drawGPSLCD() are also skipped for the
    // base below, so this line is the only place that needs to change
    // if a GPS module is added to the base later.
    GPSserial.end();

    // Use the manually-entered coordinates (see BASE_MANUAL_LAT/LON
    // above) as the base's position. getOwnPosition() already reads
    // baseLat/baseLon/baseGPSValid for the base, so setting them here
    // once at boot is enough to make distance/bearing work correctly
    // in both directions (field node -> base, and base -> field node)
    // for every node on the network, without any GPS hardware on the
    // base itself.
    if (BASE_HAS_MANUAL_POSITION) {
      baseLat = BASE_MANUAL_LAT;
      baseLon = BASE_MANUAL_LON;
      baseGPSValid = true;
    }
  }

  analogReadResolution(12);
  analogSetPinAttenuation(
    BATTERY_ADC,
    ADC_11db
  );

  // SOS GPIO34 needs external pull-up.
  pinMode(SOS_BUTTON_PIN, INPUT);

  // Active buzzer: plain digital on/off, no PWM/LEDC needed.
  pinMode(BUZZER_PIN, OUTPUT);
  digitalWrite(BUZZER_PIN, LOW);

  // OLED
  Serial.println("Starting OLED...");

  if (oled.begin(0x3C, true)) {
    oledOK = true;

    oled.clearDisplay();
    oled.setTextSize(1);
    oled.setTextColor(SH110X_WHITE);

    oled.setCursor(0, 0);
    oled.println("FIELD COMM SYSTEM");

    oled.setCursor(0, 16);
    oled.print("NODE #");
    oled.println(deviceId);

    oled.setCursor(0, 32);
    oled.println("XOR");

    oled.setCursor(0, 48);
    oled.println("STARTING...");

    oled.display();

    Serial.println("OLED OK");
  } else {
    oledOK = false;
    Serial.println("OLED ERROR");
  }

  // LCD
  Serial.println("Starting LCD...");

  lcd.begin(16, 2, Wire);
  lcdOK = true;

  lcd.setBacklight(255);
  lcd.clear();

  lcd.setCursor(0, 0);
  lcd.print("FIELD COMM");
  lcd.setCursor(0, 1);
  lcd.print("Starting...");

  // LoRa
  Serial.println("Starting LoRa...");

  SPI.begin(
    LORA_SCK,
    LORA_MISO,
    LORA_MOSI,
    LORA_CS
  );

  LoRa.setPins(
    LORA_CS,
    LORA_RST,
    LORA_DIO0
  );

  if (LoRa.begin(LORA_FREQUENCY)) {
    loraOK = true;

    LoRa.setTxPower(17);
    LoRa.setSpreadingFactor(7);
    LoRa.setSignalBandwidth(125E3);
    LoRa.setCodingRate4(5);
    LoRa.onTxDone(onTxDone);

    Serial.println("LORA OK");
  } else {
    loraOK = false;
    Serial.println("LORA ERROR");

    lcd.clear();
    lcd.setCursor(0, 0);
    lcd.print("LORA ERROR");
  }

  message[0] = '\0';

  lcdDirty = true;
  oledDirty = true;

  lastActivityTime = millis();
  lastHeartbeat = millis();

  Serial.print("DEVICE ID: ");
  Serial.println(deviceId);

  Serial.print("MODE: ");
  Serial.println(
    IS_BASE_NODE ? "BASE STATION" : "FIELD NODE"
  );

  Serial.println("XOR CIPHER READY");
  Serial.println("SYSTEM READY");
  if (IS_BASE_NODE) emitSerialEvent("READY", "BASE");

  beep(2000, 100);
}

// ============================================================
// MAIN LOOP
// ============================================================

void loop() {
  // Laptop gateway service (RANGER|.../@RANGER|... over USB serial).
  // Non-blocking: drains whatever's currently in the Serial buffer,
  // dispatches complete lines, and returns.
  updateSerialBridge();

  updateKeypadExpander();
  char key = keypadExpanderGetKey();

  if (key) {
    Serial.print("KEY: ");
    Serial.println(key);

    if (displaysAsleep) {
      wakeDisplays();
    } else {
      wakeDisplays();
      handleKey(key);
    }
  }

  updateInboxStorage();
  updateNodeStorage();
  updateMultiTap();
  receiveMessage();
  updateTX();
  updateAck();
  updateBroadcastRepeat();
  updateSOSClearRepeat();
  updateGPS();            // harmless no-op if no GPS module is wired up
  updateBasePosition();   // self-guards for IS_BASE_NODE and manual-position
  updateOwnPositionTransition();
  updateBattery();
  updateHeartbeat();
  updateSOSButton();
  updateBuzzer();
  updateIdleSleep();
  refreshLCD();
  refreshOLED();
}

