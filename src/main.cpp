#include "board_config.h"
#include <errno.h>

BridgeWebServer server(80);

static bool shouldReboot = false;
static uint32_t rebootAt = 0;

static bool uploadStarted = false;
static bool uploadCompleted = false;
static bool headerChecked = false;
static bool isGzipUpload = false;
static bool allowNonDout = false;
static uint8_t headerBuf[4];
static size_t headerLen = 0;
static size_t expectedSize = 0;
static String expectedMd5 = "";
static String uploadErr = "";

static bool isValidHexMd5(const String& s) {
    if (s.length() != 32) return false;
    for (size_t i = 0; i < 32; i++) {
        char c = s[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

static bool parsePositiveSize(const String& s, size_t& out) {
    String t = s;
    t.trim();
    if (t.length() == 0 || t[0] < '0' || t[0] > '9') return false;
    errno = 0;
    char* endPtr = nullptr;
    unsigned long val = strtoul(t.c_str(), &endPtr, 10);
    if (errno == ERANGE || endPtr == t.c_str() || *endPtr != '\0' || val == 0) return false;
    out = (size_t)val;
    return true;
}

static void handleInfo() {
    char buf[320];
    int n = snprintf(
        buf, sizeof(buf),
        "{\"chip\":\"%s\",\"bridgeVersion\":\"%s\",\"channel\":%d,\"chipId\":\"%06X\",\"mac\":\"%s\",\"sketchSize\":%u,\"freeSketchSpace\":%u,\"maxOtaSpace\":%u,\"flashSize\":%u}",
        bridgeChipName(),
        bridgeFwVersion(),
        bridgeApChannel(),
        (unsigned)bridgeGetChipId(),
        WiFi.softAPmacAddress().c_str(),
        (unsigned)bridgeGetSketchSize(),
        (unsigned)bridgeGetFreeSketchSpace(),
        (unsigned)bridgeGetMaxOtaSpace(),
        (unsigned)bridgeGetFlashSize()
    );
    server.sendHeader("Connection", "close");
    if (n <= 0 || (size_t)n >= sizeof(buf)) {
        server.send(500, "application/json", "{\"error\":\"info buffer overflow\"}");
        return;
    }
    server.send(200, "application/json", buf);
}

static void handleUpdateFinish() {
    server.sendHeader("Connection", "close");
    bool ok = uploadStarted && uploadCompleted && uploadErr.length() == 0 && !Update.hasError() && Update.isFinished();

    String errMsg = uploadErr;
    if (!ok && errMsg.length() == 0) {
        errMsg = Update.hasError() ? bridgeGetUpdateError() : String("No firmware uploaded");
    }

    uploadStarted = false;
    uploadCompleted = false;
    uploadErr = "";

    if (ok) {
        server.send(200, "text/plain", "OK");
        shouldReboot = true;
        rebootAt = millis() + 800;
    } else {
        bridgeAbortUpdate();
        server.send(400, "text/plain", "ERR: " + errMsg);
    }
}

static bool beginUpdateFromHeader() {
    bool isRawEsp = (headerBuf[0] == 0xE9);
    bool isGzip = bridgeSupportsGzip() && (headerBuf[0] == 0x1F && headerBuf[1] == 0x8B);

    if (!isRawEsp && !isGzip) {
        uploadErr = "Invalid firmware header";
        return false;
    }

    // ESP8285 internal 1 MB flash requires DOUT mode (header byte 2 == 0x03).
    if (bridgeRequireDout() && isGzip && !allowNonDout) {
        uploadErr = "Gzip upload blocked on DOUT-required chip";
        return false;
    }
    if (bridgeRequireDout() && isRawEsp && headerBuf[2] != 0x03 && !allowNonDout) {
        uploadErr = "Non-DOUT flash mode rejected";
        return false;
    }

    isGzipUpload = isGzip;
    size_t maxSketchSpace = bridgeGetMaxOtaSpace();
    size_t updateSize = (!isGzipUpload && expectedSize > 0) ? expectedSize : maxSketchSpace;

    if (updateSize == 0 || updateSize > maxSketchSpace) {
        uploadErr = "Not enough flash space";
        return false;
    }

    if (!Update.begin(updateSize, U_FLASH)) {
        uploadErr = bridgeGetUpdateError();
        return false;
    }

    // setMD5 must be called strictly after Update.begin().
    if (expectedMd5.length() > 0) {
        if (!Update.setMD5(expectedMd5.c_str())) {
            uploadErr = "Invalid X-MD5 header";
            bridgeAbortUpdate();
            return false;
        }
    }

    if (Update.write(headerBuf, headerLen) != headerLen) {
        uploadErr = bridgeGetUpdateError();
        bridgeAbortUpdate();
        return false;
    }

    headerChecked = true;
    return true;
}

static void handleUpdateUpload() {
    HTTPUpload& upload = server.upload();

    if (upload.status == UPLOAD_FILE_START) {
        uploadStarted = true;
        uploadCompleted = false;
        headerChecked = false;
        isGzipUpload = false;
        allowNonDout = false;
        headerLen = 0;
        expectedSize = 0;
        expectedMd5 = "";
        uploadErr = "";

        if (shouldReboot) {
            uploadErr = "Reboot pending";
            return;
        }

        bridgeAbortUpdate();

        if (server.hasHeader("X-FileSize")) {
            if (!parsePositiveSize(server.header("X-FileSize"), expectedSize)) {
                uploadErr = "Invalid X-FileSize header";
                return;
            }
        }

        if (server.hasHeader("X-MD5")) {
            String md5 = server.header("X-MD5");
            md5.trim();
            if (!isValidHexMd5(md5)) {
                uploadErr = "Invalid X-MD5 header";
                return;
            }
            md5.toLowerCase();
            expectedMd5 = md5;
        }

        if (server.hasHeader("X-Allow-Non-Dout")) {
            String v = server.header("X-Allow-Non-Dout");
            v.trim();
            allowNonDout = (v == "1" || v.equalsIgnoreCase("true"));
        }
    } else if (upload.status == UPLOAD_FILE_WRITE) {
        if (uploadErr.length() > 0 || upload.currentSize == 0) return;

        size_t offset = 0;
        if (!headerChecked) {
            size_t need = sizeof(headerBuf) - headerLen;
            size_t take = (upload.currentSize < need) ? upload.currentSize : need;
            memcpy(headerBuf + headerLen, upload.buf, take);
            headerLen += take;
            offset += take;

            if (headerLen < sizeof(headerBuf)) {
                return;
            }
            if (!beginUpdateFromHeader()) {
                return;
            }
        }

        size_t remaining = upload.currentSize - offset;
        if (remaining > 0) {
            if (Update.write(upload.buf + offset, remaining) != remaining) {
                uploadErr = bridgeGetUpdateError();
                bridgeAbortUpdate();
            }
        }
    } else if (upload.status == UPLOAD_FILE_END) {
        if (uploadErr.length() > 0) {
            bridgeAbortUpdate();
            return;
        }
        if (!headerChecked) {
            uploadErr = "Firmware image too small";
            bridgeAbortUpdate();
            return;
        }
        if (expectedSize > 0 && upload.totalSize != expectedSize) {
            uploadErr = "Uploaded size mismatch";
            bridgeAbortUpdate();
            return;
        }
        bool allowRemaining = (isGzipUpload || expectedSize == 0);
        if (!Update.end(allowRemaining)) {
            uploadErr = bridgeGetUpdateError();
            return;
        }
        uploadCompleted = true;
    } else if (upload.status == UPLOAD_FILE_ABORTED) {
        uploadErr = "Upload aborted";
        bridgeAbortUpdate();
    }
}

void setup() {
    char ssid[32];
    snprintf(ssid, sizeof(ssid), "RX_OTA_BRIDGE_%06X", (unsigned)bridgeGetChipId());
    bridgeStartWifiAp(ssid);

    const char* headerKeys[] = { "X-MD5", "X-FileSize", "X-Allow-Non-Dout" };
    server.collectHeaders(headerKeys, sizeof(headerKeys) / sizeof(headerKeys[0]));

    server.on("/info", HTTP_GET, handleInfo);
    server.on("/update", HTTP_POST, handleUpdateFinish, handleUpdateUpload);
    server.begin();
}

void loop() {
    server.handleClient();
    if (shouldReboot && (int32_t)(millis() - rebootAt) >= 0) {
        shouldReboot = false;
        WiFi.softAPdisconnect(true);
        delay(150);
        ESP.restart();
    }
    yield();
}
