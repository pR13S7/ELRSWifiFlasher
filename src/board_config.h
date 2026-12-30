#pragma once

#include <Arduino.h>

#ifndef BRIDGE_FW_VERSION
    #define BRIDGE_FW_VERSION "1.1.1"
#endif

#if defined(ESP8266)
    #include <ESP8266WiFi.h>
    #include <ESP8266WebServer.h>
    #include <Updater.h>
    using BridgeWebServer = ESP8266WebServer;
    #ifndef BRIDGE_CHIP_NAME
        #define BRIDGE_CHIP_NAME "esp8285"
    #endif
    #ifndef BRIDGE_REQUIRE_DOUT
        #define BRIDGE_REQUIRE_DOUT 1
    #endif
#elif defined(ESP32)
    #include <WiFi.h>
    #include <WebServer.h>
    #include <Update.h>
    #include <esp_ota_ops.h>
    using BridgeWebServer = WebServer;
    #ifndef BRIDGE_CHIP_NAME
        #define BRIDGE_CHIP_NAME "esp32"
    #endif
    #ifndef BRIDGE_REQUIRE_DOUT
        #define BRIDGE_REQUIRE_DOUT 0
    #endif
#else
    #error "Unsupported target platform: define an ESP8266/ESP8285 or ESP32 environment in platformio.ini"
#endif

inline const char* bridgeChipName() {
    return BRIDGE_CHIP_NAME;
}

inline const char* bridgeFwVersion() {
    return BRIDGE_FW_VERSION;
}

inline bool bridgeRequireDout() {
    return (BRIDGE_REQUIRE_DOUT != 0);
}

inline bool bridgeSupportsGzip() {
#if defined(ESP8266)
    return true;
#else
    return false;
#endif
}

inline uint32_t bridgeGetChipId() {
#if defined(ESP8266)
    return ESP.getChipId();
#else
    uint64_t mac = ESP.getEfuseMac();
    return ((uint32_t)((mac >> 24) & 0xFFULL) << 16) |
           ((uint32_t)((mac >> 32) & 0xFFULL) << 8)  |
           ((uint32_t)((mac >> 40) & 0xFFULL));
#endif
}

inline int bridgeApChannel() {
    static const int kChannels[3] = { 1, 6, 11 };
    return kChannels[bridgeGetChipId() % 3];
}

inline size_t bridgeGetSketchSize() {
    return ESP.getSketchSize();
}

inline size_t bridgeGetFreeSketchSpace() {
#if defined(ESP8266)
    return ESP.getFreeSketchSpace();
#else
    const esp_partition_t* next = esp_ota_get_next_update_partition(nullptr);
    return next ? (size_t)next->size : (size_t)ESP.getFreeSketchSpace();
#endif
}

inline size_t bridgeGetMaxOtaSpace() {
    size_t freeSpace = bridgeGetFreeSketchSpace();
#if defined(ESP8266)
    return (freeSpace > 0x1000) ? ((freeSpace - 0x1000) & 0xFFFFF000) : 0;
#else
    return freeSpace & 0xFFFFF000;
#endif
}

inline size_t bridgeGetFlashSize() {
#if defined(ESP8266)
    return ESP.getFlashChipRealSize();
#else
    return ESP.getFlashChipSize();
#endif
}

inline String bridgeGetUpdateError() {
#if defined(ESP8266)
    return Update.getErrorString();
#else
    return String(Update.errorString());
#endif
}

inline void bridgeAbortUpdate() {
#if defined(ESP32)
    if (Update.isRunning()) {
        Update.abort();
    }
#else
    if (Update.isRunning()) {
        if (!Update.hasError() && Update.remaining() == 0) {
            uint8_t dummy = 0;
            Update.write(&dummy, 1);
        }
        Update.end(false);
    }
#endif
}

inline void bridgeStartWifiAp(const char* ssid) {
    WiFi.persistent(false);
    WiFi.mode(WIFI_AP);
#if defined(ESP8266)
    WiFi.setSleepMode(WIFI_NONE_SLEEP);
    WiFi.setOutputPower(20.5f);
#else
    WiFi.setSleep(false);
    WiFi.setTxPower(WIFI_POWER_19_5dBm);
#endif
    WiFi.softAP(ssid, nullptr, bridgeApChannel());
}
