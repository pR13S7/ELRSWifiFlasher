#include <Arduino.h>
#include <ESP8266WiFi.h>
#include <ESP8266WebServer.h>
#include <Updater.h>

ESP8266WebServer server(80);

static bool shouldReboot = false;
static uint32_t rebootAt = 0;
static String uploadErr = "";
static bool headerChecked = false;
static size_t expectedSize = 0;

static void handleInfo() {
    char buf[220];
    snprintf(
        buf, sizeof(buf),
        "{\"chipId\":\"%06X\",\"mac\":\"%s\",\"sketchSize\":%u,\"freeSketchSpace\":%u,\"flashSize\":%u}",
        ESP.getChipId(),
        WiFi.softAPmacAddress().c_str(),
        ESP.getSketchSize(),
        ESP.getFreeSketchSpace(),
        ESP.getFlashChipRealSize()
    );
    server.sendHeader("Connection", "close");
    server.send(200, "application/json", buf);
}

static void handleUpdateFinish() {
    server.sendHeader("Connection", "close");
    if (uploadErr.length() == 0 && !Update.hasError()) {
        server.send(200, "text/plain", "OK");
        shouldReboot = true;
        rebootAt = millis() + 800;
    } else {
        String msg = uploadErr.length() ? uploadErr : Update.getErrorString();
        server.send(400, "text/plain", "ERR: " + msg);
    }
}

static void handleUpdateUpload() {
    HTTPUpload& upload = server.upload();

    if (upload.status == UPLOAD_FILE_START) {
        uploadErr = "";
        headerChecked = false;
        expectedSize = 0;

        size_t freeSpace = ESP.getFreeSketchSpace();
        size_t maxSketchSpace = (freeSpace > 0x1000) ? ((freeSpace - 0x1000) & 0xFFFFF000) : 0;

        if (server.hasHeader("X-FileSize")) {
            expectedSize = (size_t)strtoul(server.header("X-FileSize").c_str(), nullptr, 10);
        }

        size_t updateSize = expectedSize ? expectedSize : maxSketchSpace;
        if (updateSize == 0 || updateSize > freeSpace) {
            uploadErr = "Not enough flash space";
            return;
        }

        if (!Update.begin(updateSize, U_FLASH)) {
            uploadErr = Update.getErrorString();
            return;
        }

        // Важливо: setMD5 викликається строго ПІСЛЯ Update.begin()
        if (server.hasHeader("X-MD5")) {
            String md5 = server.header("X-MD5");
            md5.trim();
            if (md5.length() == 32) {
                Update.setMD5(md5.c_str());
            }
        }
    } else if (upload.status == UPLOAD_FILE_WRITE) {
        if (uploadErr.length() > 0) return;

        if (!headerChecked && upload.currentSize > 0) {
            uint8_t b0 = upload.buf[0];
            bool isRawEsp = (b0 == 0xE9);
            bool isGzip = (upload.currentSize >= 2 && b0 == 0x1F && upload.buf[1] == 0x8B);
            if (!isRawEsp && !isGzip) {
                uploadErr = "Invalid firmware header";
                Update.end(false);
                return;
            }
            headerChecked = true;
        }

        if (Update.write(upload.buf, upload.currentSize) != upload.currentSize) {
            uploadErr = Update.getErrorString();
            Update.end(false);
        }
    } else if (upload.status == UPLOAD_FILE_END) {
        if (uploadErr.length() > 0) {
            if (Update.isRunning()) Update.end(false);
            return;
        }
        if (expectedSize > 0 && upload.totalSize != expectedSize) {
            uploadErr = "Uploaded size mismatch";
            Update.end(false);
            return;
        }
        if (!Update.end(true)) {
            uploadErr = Update.getErrorString();
        }
    } else if (upload.status == UPLOAD_FILE_ABORTED) {
        uploadErr = "Upload aborted";
        if (Update.isRunning()) Update.end(false);
    }
}

void setup() {
    WiFi.persistent(false);
    WiFi.mode(WIFI_AP);
    WiFi.setSleepMode(WIFI_NONE_SLEEP);
    WiFi.setOutputPower(20.5f);

    char ssid[32];
    snprintf(ssid, sizeof(ssid), "RX_OTA_BRIDGE_%04X", (uint16_t)(ESP.getChipId() & 0xFFFF));
    WiFi.softAP(ssid);

    const char* headerKeys[] = { "X-MD5", "X-FileSize" };
    server.collectHeaders(headerKeys, 2);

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