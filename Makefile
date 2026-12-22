# Builds AtherosWifi.kext with Command Line Tools + MacKernelSDK (no Xcode project needed).
SDK      := vendor/MacKernelSDK-master
OUT      := build/AtherosWifi.kext
BIN      := $(OUT)/Contents/MacOS/AtherosWifi
CFLAGS   := -target x86_64-apple-macos10.15 -mkernel -fno-builtin -fno-common -nostdinc \
            -DKERNEL -DKERNEL_PRIVATE -DDRIVER_PRIVATE -DAPPLE -DNeXT \
            -I$(SDK)/Headers -O2 -g -Wall -Wno-unused-parameter -Wno-vla-cxx-extension
CXXFLAGS := $(CFLAGS) -std=gnu++17 -fapple-kext -fno-rtti -fno-exceptions
LDFLAGS  := -target x86_64-apple-macos10.15 -nostdlib -Xlinker -kext \
            -L$(SDK)/Library/x86_64 -lkmod -lcc_kext

SRCS := src/AtherosWifi.cpp src/CopyEngine.cpp src/Bmi.cpp src/Firmware.cpp src/Htc.cpp src/Scan.cpp src/Htt.cpp src/Connect.cpp src/Control.cpp src/Net.cpp src/Power.cpp src/kmod_info.c src/FirmwareBlobs.s
OBJS := $(patsubst src/%,build/obj/%.o,$(SRCS))

all: $(BIN) $(OUT)/Contents/Info.plist

build/obj/%.cpp.o: src/%.cpp src/AtherosWifi.hpp
	@mkdir -p $(dir $@); clang++ $(CXXFLAGS) -c $< -o $@
build/obj/%.c.o: src/%.c
	@mkdir -p $(dir $@); clang $(CFLAGS) -c $< -o $@
build/obj/%.s.o: src/%.s firmware/firmware-6.bin firmware/board-2.bin
	@mkdir -p $(dir $@); clang -target x86_64-apple-macos10.15 -c $< -o $@

$(BIN): $(OBJS)
	@mkdir -p $(dir $@); clang++ $(LDFLAGS) $^ -o $@

$(OUT)/Contents/Info.plist: Info.plist
	@mkdir -p $(dir $@); cp $< $@

clean:
	rm -rf build
.PHONY: all clean
