#!/bin/sh
# Boots the ISO in a headless QEMU, then saves a screenshot and the serial log.
# Usage: screenshot.sh <iso> <out-dir> <disk-image> [uefi-firmware]
#
# Environment:
#   WAIT=5        seconds to wait after boot
#   MEMORY=256M   RAM size
#   KEYS="h i ret"  QEMU key names to type after WAIT (tests the keyboard driver)
#   MONITOR="mouse_move 40 10; mouse_button 1; mouse_button 0"
#                 QEMU monitor commands to run after KEYS (tests the mouse)
#   NIC=e1000     the network card: e1000 or rtl8139
#   CPU=max       QEMU CPU model (max has SMEP and SMAP; the default has neither)
#   SMP=4         number of CPUs (default 1)
#   IOMMU=1       add an Intel VT-d IOMMU (DMA and interrupt remapping);
#                 IOMMU=dma-only leaves interrupt remapping out
#   STEP=0.3      seconds between MONITOR commands (lower it for double clicks)
#   ACPI_TABLE=build/acpi-test.aml  an extra ACPI table (the test battery and thermal zone)
#   REPO=build/repo  serve this folder on port 8080 meanwhile (apt tests)
#   USB=xhci  an xHCI controller with a USB keyboard and mouse. PS/2 stays,
#             so a typed key arrives twice: once per driver. That's the test.
#
# With FIRMWARE=uefi, keep WAIT at 20 or more: the system reports a finished
# boot (SYS_BOOT_COMPLETE) ten seconds after the shell starts, and that has
# to happen before QEMU quits, or ShoolLoader's boot-attempt counter is left
# behind (OVMF keeps UEFI variables in a NvVars file on the FAT disk, so it
# survives into the next boot, which would then start in safe mode).
set -eu

ISO="$1"
OUT="$2"
DISK="$3"
FIRMWARE="${4:-}"
WAIT="${WAIT:-5}"
MEMORY="${MEMORY:-256M}"
KEYS="${KEYS:-}"
MONITOR="${MONITOR:-}"
STEP="${STEP:-0.3}"

rm -f "$OUT/screen.png" "$OUT/serial.log"

if [ -n "${REPO:-}" ]; then
    "$OUT/tools/serve" "$REPO" 8080 > "$OUT/serve.log" 2>&1 &
    SERVER=$!
    trap 'kill $SERVER 2>/dev/null' EXIT
fi

IOMMU_DEVICE=""
if [ -n "${IOMMU:-}" ]; then
    IOMMU_DEVICE="-device intel-iommu,intremap=on" # before the devices it translates
    if [ "$IOMMU" = "dma-only" ]; then
        IOMMU_DEVICE="-device intel-iommu,intremap=off" # VT-d without interrupt remapping
    fi
fi

# USB=xhci: an xHCI controller with a keyboard and a mouse. The PS/2 ones
# stay (this QEMU can't turn them off), so a typed key arrives twice: once
# through PS/2, once through USB. Doubled keys in the shot are the test.
if [ "${USB:-}" = "xhci" ]; then
    USB_DEVICE="-device qemu-xhci -device usb-kbd -device usb-mouse"
else
    USB_DEVICE=""
fi

# shellcheck disable=SC2086
set -- -M q35 -m "$MEMORY" $IOMMU_DEVICE -cdrom "$ISO" -boot d \
    -drive "file=$DISK,format=raw,if=none,id=disk" -device ide-hd,drive=disk,bus=ide.0 \
    -netdev user,id=net -device "${NIC:-e1000},netdev=net" $USB_DEVICE \
    -display none -serial "file:$OUT/serial.log" -monitor stdio
if [ -n "${ACPI_TABLE:-}" ]; then
    set -- "$@" -acpitable "file=$ACPI_TABLE"
fi
if [ -n "${CPU:-}" ]; then
    set -- "$@" -cpu "$CPU"
fi
if [ -n "${SMP:-}" ]; then
    set -- "$@" -smp "$SMP"
fi
if [ -n "$FIRMWARE" ]; then
    set -- "$@" -bios "$FIRMWARE"
fi

{
    sleep "$WAIT"
    for key in $KEYS; do
        echo "sendkey $key"
        sleep 0.15
    done
    # (if-statements, not `[ ] &&`: under `set -e` a false test would end
    # this block early and QEMU would never get "quit")
    echo "$MONITOR" | tr ';' '\n' | while read -r command; do
        if [ -n "$command" ]; then
            echo "$command"
            sleep "$STEP"
        fi
    done
    if [ -n "$KEYS$MONITOR" ]; then
        sleep 1
    fi
    echo "screendump $OUT/screen.png -f png"
    sleep 1
    echo "quit"
} | qemu-system-x86_64 "$@" > /dev/null

echo "--- serial log ($OUT/serial.log) ---"
cat "$OUT/serial.log"
echo "--- screenshot: $OUT/screen.png ---"
