// Linux-firmware ath10k/QCA9377/hw1.0 files, built into the kext (see firmware/ for SHA256s).
    .section __TEXT,__const
    .globl _ath_fw_file
    .p2align 4
_ath_fw_file:
    .incbin "firmware/firmware-6.bin"
Lfw_end:
    .globl _ath_board_file
    .p2align 4
_ath_board_file:
    .incbin "firmware/board-2.bin"
Lboard_end:
    .globl _ath_fw_file_len
    .globl _ath_board_file_len
    .p2align 2
_ath_fw_file_len:
    .long Lfw_end - _ath_fw_file
_ath_board_file_len:
    .long Lboard_end - _ath_board_file
