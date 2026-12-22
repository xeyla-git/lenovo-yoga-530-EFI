// atherosctl: control the AtherosWifi driver from Terminal.
//   atherosctl scan                 list networks
//   atherosctl connect <name>       asks for the password (hidden), joins with WPA2
//   atherosctl status | disconnect
// The password never reaches the driver: the WPA2 key (PMK) is derived here with PBKDF2-SHA1
// (4096 rounds, salt = network name), and only that key is sent.
#include <IOKit/IOKitLib.h>
#include <CommonCrypto/CommonKeyDerivation.h>
#include <readpassphrase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int call(const char *cmd, size_t len) {
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AtherosWifi"));
    if (!svc) { fprintf(stderr, "AtherosWifi driver is not loaded\n"); return 1; }
    io_connect_t conn = 0;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS) { fprintf(stderr, "cannot open the driver (0x%x)\n", kr); return 1; }
    char out[4096];
    size_t outLen = sizeof(out) - 1;
    kr = IOConnectCallStructMethod(conn, 0, cmd, len, out, &outLen);
    IOServiceClose(conn);
    if (kr != KERN_SUCCESS) { fprintf(stderr, "driver call failed (0x%x)\n", kr); return 1; }
    out[outLen] = 0;
    fputs(out, stdout);
    return strncmp(out, "error", 5) == 0 ? 2 : 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && (!strcmp(argv[1], "scan") || !strcmp(argv[1], "status") || !strcmp(argv[1], "disconnect") || !strcmp(argv[1], "pause") || !strcmp(argv[1], "resume"))) {
        if (!strcmp(argv[1], "scan")) fprintf(stderr, "scanning (about 10 seconds)...\n");
        return call(argv[1], strlen(argv[1]));
    }
    if (argc == 3 && !strcmp(argv[1], "connect")) {
        const char *ssid = argv[2];
        size_t sl = strlen(ssid);
        if (!sl || sl > 32 || strchr(ssid, '\n')) { fprintf(stderr, "bad network name\n"); return 1; }
        char pass[128];
        if (isatty(STDIN_FILENO)) {
            if (!readpassphrase("Password: ", pass, sizeof(pass), RPP_REQUIRE_TTY)) return 1;
        } else {
            if (!fgets(pass, sizeof(pass), stdin)) return 1;
            pass[strcspn(pass, "\r\n")] = 0;
        }
        size_t pl = strlen(pass);
        if (pl < 8 || pl > 63) { memset(pass, 0, sizeof(pass)); fprintf(stderr, "WPA2 passwords are 8-63 characters\n"); return 1; }
        unsigned char pmk[32], sn[32];
        int r = CCKeyDerivationPBKDF(kCCPBKDF2, pass, pl, (const uint8_t *)ssid, sl, kCCPRFHmacAlgSHA1, 4096, pmk, 32);
        memset(pass, 0, sizeof(pass));
        if (r) { fprintf(stderr, "key derivation failed\n"); return 1; }
        arc4random_buf(sn, sizeof(sn));                    // SNonce
        char cmd[256];
        int n = snprintf(cmd, sizeof(cmd), "connect\n%s\n", ssid);
        for (int i = 0; i < 32; i++) n += snprintf(cmd + n, sizeof(cmd) - n, "%02x", pmk[i]);
        n += snprintf(cmd + n, sizeof(cmd) - n, "\n");
        for (int i = 0; i < 32; i++) n += snprintf(cmd + n, sizeof(cmd) - n, "%02x", sn[i]);
        memset(pmk, 0, sizeof(pmk));
        fprintf(stderr, "connecting to %s...\n", ssid);
        r = call(cmd, (size_t)n);
        memset(cmd, 0, sizeof(cmd));
        return r;
    }
    fprintf(stderr, "usage: atherosctl scan | status | disconnect | connect <name>\n");
    return 1;
}
