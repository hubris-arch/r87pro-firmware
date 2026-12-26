#!/usr/bin/env python3
"""
WB32-DFU Verified Flasher & Recovery Tool (Windows WinUSB via ctypes).

DISEÑO SEGURO:
- Valida previamente la estructura ARM Cortex-M3 del archivo .bin (MSP en SRAM,
  Reset_Handler Thumb-2 en Flash, tamaño <= Flash del MCU).
- NUNCA toca las áreas INFO4/INFO5/INFO6 ni desactiva Read Protection. Si el chip
  responde 0x1A (CMD_BACK_READ_PROTECT), aborta al instante.
- Sin --yes-flash se ejecuta en modo simulación (--dry-run) sin borrar ni escribir.
- Con --yes-flash borra, escribe y verifica CADA PÁGINA de 256 bytes con CMD_READ,
  y al terminar vuelve a leer todo el rango escrito y comprueba el SHA-256 completo.
- Sirve tanto para cargar el firmware compilado como para restaurar el respaldo
  original backups/R87Pro-REV0004-original.bin.
"""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import hashlib
import os
import struct
import sys

# Reutilizamos el descubrimiento WinUSB y constantes base de wb32_readonly_dump.py
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wb32_readonly_dump import (  # noqa: E402
    CMD_BACK_READ_PROTECT,
    CMD_BACK_SUCCESS,
    CMD_GET_INFO,
    CMD_READ,
    CMD_RESET,
    DEFAULT_FLASH_ADDR,
    EP_BULK_IN,
    EP_BULK_OUT,
    READ_BUFFER_SIZE,
    WB32ReadOnlyDFU,
    discover_winusb_dfu_path,
)

CMD_ERASE = 0x5E
CMD_WRITE_PAGE = 0x6A
FLASH_PAGE_SIZE = 256


class WB32VerifiedFlasher(WB32ReadOnlyDFU):
    """Extiende el cliente WinUSB solo con borrado/escritura de páginas Flash (0x08000000+)."""

    def _xfer_rw(self, cmd: bytes) -> bytes:
        # Bloqueo estricto: prohibir cualquier escritura fuera de Flash principal (>= 0x08000000 y < 0x08040000)
        opcode = cmd[0]
        if opcode not in (CMD_GET_INFO, CMD_READ, CMD_RESET, CMD_ERASE, CMD_WRITE_PAGE):
            raise PermissionError(f"Opcode 0x{opcode:02X} no permitido.")

        if opcode in (CMD_ERASE, CMD_WRITE_PAGE):
            addr = struct.unpack_from("<I", cmd, 4)[0]
            if not (0x08000000 <= addr < 0x08040000):
                raise PermissionError(
                    f"BLOQUEADO POR SEGURIDAD: dirección 0x{addr:08X} fuera de Flash principal (INFO4/5/6 prohibidas)."
                )

        tx_buf = ctypes.create_string_buffer(cmd, len(cmd))
        written = wintypes.ULONG(0)
        ok = self.winusb.WinUsb_WritePipe(
            self.usb_handle, EP_BULK_OUT, tx_buf, len(cmd), ctypes.byref(written), None
        )
        if not ok or written.value != len(cmd):
            raise OSError(
                f"WinUsb_WritePipe falló (err={ctypes.get_last_error()}, enviados={written.value}/{len(cmd)})"
            )

        # Regla ZLP de wb32-dfu-updater cuando cmd_len es múltiplo de 64
        if len(cmd) % 64 == 0:
            zwritten = wintypes.ULONG(0)
            self.winusb.WinUsb_WritePipe(
                self.usb_handle, EP_BULK_OUT, None, 0, ctypes.byref(zwritten), None
            )

        rx_buf = ctypes.create_string_buffer(READ_BUFFER_SIZE)
        read_len = wintypes.ULONG(0)
        ok = self.winusb.WinUsb_ReadPipe(
            self.usb_handle, EP_BULK_IN, rx_buf, READ_BUFFER_SIZE, ctypes.byref(read_len), None
        )
        if not ok:
            raise OSError(f"WinUsb_ReadPipe falló (err={ctypes.get_last_error()})")
        return rx_buf.raw[: read_len.value]

    def erase_page(self, page_addr: int) -> None:
        cmd = struct.pack("<4BII", CMD_ERASE, 0x00, 0x00, 0x00, page_addr, 1)
        resp = self._xfer_rw(cmd)
        if len(resp) != 2 or resp[1] != CMD_BACK_SUCCESS:
            code = resp[1] if len(resp) > 1 else -1
            if code == CMD_BACK_READ_PROTECT:
                raise RuntimeError("Chip en Read Protection (0x1A). Abortado sin tocar INFO4/5/6.")
            raise RuntimeError(f"CMD_ERASE falló en 0x{page_addr:08X} (status=0x{code:02X})")

    def write_page(self, page_addr: int, data: bytes) -> None:
        if len(data) != FLASH_PAGE_SIZE:
            raise ValueError("write_page requiere exactamente 256 bytes")
        cmd = struct.pack("<4BII", CMD_WRITE_PAGE, 0x00, 0x00, 0x00, page_addr, FLASH_PAGE_SIZE) + data
        resp = self._xfer_rw(cmd)
        if len(resp) != 2 or resp[1] != CMD_BACK_SUCCESS:
            code = resp[1] if len(resp) > 1 else -1
            if code == CMD_BACK_READ_PROTECT:
                raise RuntimeError("Chip en Read Protection (0x1A). Abortado sin tocar INFO4/5/6.")
            raise RuntimeError(f"CMD_WRITE_PAGE falló en 0x{page_addr:08X} (status=0x{code:02X})")


def validate_arm_image(blob: bytes, max_flash: int) -> None:
    if len(blob) < 256:
        raise ValueError(f"Imagen demasiado pequeña ({len(blob)} bytes)")
    if len(blob) > max_flash:
        raise ValueError(f"Imagen ({len(blob)} B) excede la Flash del MCU ({max_flash} B)")
    msp, reset = struct.unpack_from("<II", blob, 0)
    if not (0x20000100 <= msp <= 0x20009000) or (msp % 4 != 0):
        raise ValueError(f"MSP inicial inválido: 0x{msp:08X}")
    if not (0x080000E0 <= reset < (0x08000000 + len(blob))) or ((reset & 1) != 1):
        raise ValueError(f"Reset_Handler Thumb-2 inválido: 0x{reset:08X}")
    idx = blob.find(b"\x2d\x34\xcf\xe4")
    if idx < 8 or blob[idx - 8] != 0x12 or blob[idx - 7] != 0x01:
        raise ValueError("No se encontró descriptor USB VID=342D PID=E4CF en la imagen.")
    vid, pid, bcd = struct.unpack_from("<HHH", blob, idx)
    print(f"  Imagen validada: {len(blob)} bytes | MSP=0x{msp:08X} | Reset=0x{reset:08X} | USB {vid:04X}:{pid:04X} REV_{bcd:04X}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Cargador/Restaurador WB32-DFU con verificación página a página y SHA-256."
    )
    parser.add_argument("bin_file", help="Ruta al archivo .bin a validar/flashear.")
    parser.add_argument(
        "--yes-flash",
        action="store_true",
        help="Confirmación explícita para escribir en Flash. Sin este flag solo hace simulación.",
    )
    parser.add_argument(
        "--no-reset",
        action="store_true",
        help="No enviar CMD_RESET al terminar.",
    )
    args = parser.parse_args()

    with open(args.bin_file, "rb") as f:
        raw = f.read()

    # Rellenar la última página a múltiplo de 256 bytes con 0x00 (valor borrado en WB32)
    padded_len = ((len(raw) + FLASH_PAGE_SIZE - 1) // FLASH_PAGE_SIZE) * FLASH_PAGE_SIZE
    padded = raw + b"\x00" * (padded_len - len(raw))
    expected_sha = hashlib.sha256(padded).hexdigest()

    print("=== WB32-DFU Verified Flasher ===")
    print(f"Archivo  : {args.bin_file}")
    print(f"Tamaño   : {len(raw)} bytes (alineado a {padded_len} B = {padded_len // FLASH_PAGE_SIZE} páginas)")
    print(f"SHA-256  : {expected_sha}")
    validate_arm_image(raw, 262144)

    if not args.yes_flash:
        print("\n[MODO SIMULACIÓN] No se ha enviado ningún comando de borrado ni escritura.")
        print("                  Añade --yes-flash cuando el teclado esté en DFU (342D:DFA0) y quieras cargar.")
        return 0

    path, _ = discover_winusb_dfu_path()
    if not path:
        print("[ERROR] No se encontró interfaz WinUSB activa para 342D:DFA0 (¿está en modo DFU?).")
        return 2

    with WB32VerifiedFlasher(path) as dfu:
        info = dfu.get_info()
        print(f"Bootloader v{info['bootloader_version']} | Chip ID 0x{info['chip_id']:08X} | Flash {info['flash_size']//1024} KB")
        if (info["chip_id"] & 0x3FFF) != 0x2980:
            raise RuntimeError(f"Chip ID inesperado: 0x{info['chip_id']:08X}")
        validate_arm_image(raw, info["flash_size"])

        num_pages = padded_len // FLASH_PAGE_SIZE
        print(f"Escribiendo y verificando {num_pages} páginas de 256 B desde 0x{DEFAULT_FLASH_ADDR:08X}...")
        for idx in range(num_pages):
            addr = DEFAULT_FLASH_ADDR + idx * FLASH_PAGE_SIZE
            page = padded[idx * FLASH_PAGE_SIZE : (idx + 1) * FLASH_PAGE_SIZE]
            dfu.erase_page(addr)
            dfu.write_page(addr, page)
            verify = dfu.read_chunk(addr, FLASH_PAGE_SIZE)
            if verify != page:
                raise RuntimeError(f"Fallo de verificación en página 0x{addr:08X}!")
            if (idx + 1) % 32 == 0 or (idx + 1) == num_pages:
                pct = (idx + 1) * 100 // num_pages
                print(f"  Progreso: {idx + 1:4d}/{num_pages} páginas ({pct:3d}%)", flush=True)

        print("Verificación final completa leyendo de vuelta toda la imagen...")
        readback = dfu.read_flash(DEFAULT_FLASH_ADDR, padded_len, label="[Verificación]")
        got_sha = hashlib.sha256(readback).hexdigest()
        print(f"  SHA-256 leído   : {got_sha}")
        if got_sha != expected_sha:
            raise RuntimeError("SHA-256 final NO coincide. No salgas de DFU; reintenta o restaura el backup.")
        print("[OK] ¡Verificación 100 % idéntica!")

        if not args.no_reset:
            dfu.soft_reset(500)
            print("[OK] CMD_RESET enviado. El teclado arrancará el firmware nuevo en ~0,5 s.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
