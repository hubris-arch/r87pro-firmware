#!/usr/bin/env python3
"""
WB32-DFU Strictly Read-Only Probe & Dumper (Windows WinUSB via ctypes).

SEGURIDAD POR DISEÑO:
- Este script SOLO implementa comandos de lectura y reinicio suave:
    * CMD_GET_INFO (0x01)
    * CMD_READ     (0x72)
    * CMD_RESET    (0x83)
- NO implementa ni contiene CMD_ERASE (0x5E) ni CMD_WRITE_PAGE (0x6A).
- Si el microcontrolador responde CMD_BACK_READ_PROTECT (0x1A), el script
  aborta inmediatamente sin intentar desactivar protecciones ni escribir
  en áreas INFO4/INFO5/INFO6.
- En modo --dump realiza dos lecturas completas consecutivas y verifica
  que el SHA-256 de ambas sea idéntico antes de escribir el archivo de salida.
"""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import hashlib
import os
import re
import struct
import sys
import uuid
import winreg

# ---------------------------------------------------------------------------
# Constantes del protocolo WB32-DFU (estrictamente solo lectura + reset)
# ---------------------------------------------------------------------------
WB32_DFU_VID = 0x342D
WB32_DFU_PID = 0xDFA0

EP_BULK_OUT = 0x01
EP_BULK_IN = 0x81

CMD_GET_INFO = 0x01
CMD_READ = 0x72
CMD_RESET = 0x83

CMD_BACK_SUCCESS = 0x00
CMD_BACK_ARGERR = 0x01
CMD_BACK_READ_PROTECT = 0x1A
CMD_BACK_INVALID = 0xFF

DEFAULT_FLASH_ADDR = 0x08000000
READ_CHUNK_SIZE = 256
READ_BUFFER_SIZE = 1024
TRANSFER_TIMEOUT_MS = 5000

# ---------------------------------------------------------------------------
# Constantes y estructuras Win32 / SetupAPI / WinUSB
# ---------------------------------------------------------------------------
DIGCF_PRESENT = 0x00000002
DIGCF_DEVICEINTERFACE = 0x00000010

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x00000080
FILE_FLAG_OVERLAPPED = 0x40000000
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

PIPE_TRANSFER_TIMEOUT = 0x03


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    @classmethod
    def from_string(cls, guid_str: str) -> "GUID":
        u = uuid.UUID(guid_str.strip("{} "))
        d4 = (ctypes.c_ubyte * 8)(*u.bytes[8:])
        return cls(u.time_low, u.time_mid, u.time_hi_version, d4)


class SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("InterfaceClassGuid", GUID),
        ("Flags", wintypes.DWORD),
        ("Reserved", ctypes.c_size_t),
    ]


class USB_INTERFACE_DESCRIPTOR(ctypes.Structure):
    _fields_ = [
        ("bLength", ctypes.c_ubyte),
        ("bDescriptorType", ctypes.c_ubyte),
        ("bInterfaceNumber", ctypes.c_ubyte),
        ("bAlternateSetting", ctypes.c_ubyte),
        ("bNumEndpoints", ctypes.c_ubyte),
        ("bInterfaceClass", ctypes.c_ubyte),
        ("bInterfaceSubClass", ctypes.c_ubyte),
        ("bInterfaceProtocol", ctypes.c_ubyte),
        ("iInterface", ctypes.c_ubyte),
    ]


class WINUSB_PIPE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PipeType", ctypes.c_int),
        ("PipeId", ctypes.c_ubyte),
        ("MaximumPacketSize", ctypes.c_ushort),
        ("Interval", ctypes.c_ubyte),
    ]


class ReadProtectedError(RuntimeError):
    """El microcontrolador tiene Read Protection activa (0x1A)."""


# ---------------------------------------------------------------------------
# Descubrimiento pasivo en Registro y SetupAPI
# ---------------------------------------------------------------------------
def inspect_registry_usb(vid: int, pid: int) -> list[dict]:
    """Lee de forma pasiva las instancias registradas en HKLM para VID:PID."""
    subkey = rf"SYSTEM\CurrentControlSet\Enum\USB\VID_{vid:04X}&PID_{pid:04X}"
    results: list[dict] = []
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey)
    except FileNotFoundError:
        return results

    with root:
        i = 0
        while True:
            try:
                inst = winreg.EnumKey(root, i)
                i += 1
            except OSError:
                break
            entry: dict = {"instance": inst, "service": None, "desc": None, "guids": []}
            with winreg.OpenKey(root, inst) as ikey:
                for val_name, field in [("Service", "service"), ("DeviceDesc", "desc")]:
                    try:
                        entry[field] = winreg.QueryValueEx(ikey, val_name)[0]
                    except FileNotFoundError:
                        pass
                try:
                    with winreg.OpenKey(ikey, "Device Parameters") as dp:
                        for gname in ("DeviceInterfaceGUIDs", "DeviceInterfaceGUID"):
                            try:
                                val, _ = winreg.QueryValueEx(dp, gname)
                                if isinstance(val, list):
                                    entry["guids"].extend(val)
                                elif isinstance(val, str):
                                    entry["guids"].append(val)
                            except FileNotFoundError:
                                pass
                except FileNotFoundError:
                    pass
            results.append(entry)
    return results


def find_device_interface_paths(guid_str: str, vid: int, pid: int) -> list[str]:
    """Busca rutas activas (DIGCF_PRESENT) de interfaz de dispositivo para un GUID."""
    setupapi = ctypes.WinDLL("setupapi", use_last_error=True)

    setupapi.SetupDiGetClassDevsW.argtypes = [
        ctypes.POINTER(GUID),
        wintypes.LPCWSTR,
        wintypes.HWND,
        wintypes.DWORD,
    ]
    setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p

    setupapi.SetupDiEnumDeviceInterfaces.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(GUID),
        wintypes.DWORD,
        ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
    ]
    setupapi.SetupDiEnumDeviceInterfaces.restype = wintypes.BOOL

    setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    setupapi.SetupDiGetDeviceInterfaceDetailW.restype = wintypes.BOOL

    setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]
    setupapi.SetupDiDestroyDeviceInfoList.restype = wintypes.BOOL

    guid = GUID.from_string(guid_str)
    hdev = setupapi.SetupDiGetClassDevsW(
        ctypes.byref(guid), None, None, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE
    )
    if hdev == INVALID_HANDLE_VALUE:
        return []

    needle = f"vid_{vid:04x}&pid_{pid:04x}"
    paths: list[str] = []
    try:
        idx = 0
        while True:
            ifdata = SP_DEVICE_INTERFACE_DATA()
            ifdata.cbSize = ctypes.sizeof(SP_DEVICE_INTERFACE_DATA)
            ok = setupapi.SetupDiEnumDeviceInterfaces(
                hdev, None, ctypes.byref(guid), idx, ctypes.byref(ifdata)
            )
            if not ok:
                break
            idx += 1

            req_size = wintypes.DWORD(0)
            setupapi.SetupDiGetDeviceInterfaceDetailW(
                hdev, ctypes.byref(ifdata), None, 0, ctypes.byref(req_size), None
            )
            if req_size.value == 0:
                continue

            buf = ctypes.create_string_buffer(req_size.value)
            # cbSize de SP_DEVICE_INTERFACE_DETAIL_DATA_W: 8 en x64, 6 en x86
            detail_cb = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
            struct.pack_into("<I", buf, 0, detail_cb)

            ok = setupapi.SetupDiGetDeviceInterfaceDetailW(
                hdev,
                ctypes.byref(ifdata),
                ctypes.byref(buf),
                req_size.value,
                None,
                None,
            )
            if not ok:
                continue

            raw_path = ctypes.wstring_at(ctypes.addressof(buf) + 4)
            if needle in raw_path.lower():
                paths.append(raw_path)
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(hdev)
    return paths


def discover_winusb_dfu_path() -> tuple[str | None, list[dict]]:
    """Devuelve la ruta de interfaz WinUSB activa para 342D:DFA0 si existe."""
    reg_entries = inspect_registry_usb(WB32_DFU_VID, WB32_DFU_PID)
    candidate_guids: list[str] = []
    for e in reg_entries:
        for g in e["guids"]:
            if g not in candidate_guids:
                candidate_guids.append(g)

    for g in candidate_guids:
        paths = find_device_interface_paths(g, WB32_DFU_VID, WB32_DFU_PID)
        if paths:
            return paths[0], reg_entries

    return None, reg_entries


# ---------------------------------------------------------------------------
# Cliente WinUSB de estricta solo lectura
# ---------------------------------------------------------------------------
class WB32ReadOnlyDFU:
    def __init__(self, device_path: str):
        self.device_path = device_path
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.winusb = ctypes.WinDLL("winusb", use_last_error=True)
        self._bind_api()
        self.file_handle = INVALID_HANDLE_VALUE
        self.usb_handle = ctypes.c_void_p(0)

    def _bind_api(self) -> None:
        self.kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        self.kernel32.CreateFileW.restype = ctypes.c_void_p

        self.kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        self.kernel32.CloseHandle.restype = wintypes.BOOL

        self.winusb.WinUsb_Initialize.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self.winusb.WinUsb_Initialize.restype = wintypes.BOOL

        self.winusb.WinUsb_Free.argtypes = [ctypes.c_void_p]
        self.winusb.WinUsb_Free.restype = wintypes.BOOL

        self.winusb.WinUsb_QueryInterfaceSettings.argtypes = [
            ctypes.c_void_p,
            ctypes.c_ubyte,
            ctypes.POINTER(USB_INTERFACE_DESCRIPTOR),
        ]
        self.winusb.WinUsb_QueryInterfaceSettings.restype = wintypes.BOOL

        self.winusb.WinUsb_QueryPipe.argtypes = [
            ctypes.c_void_p,
            ctypes.c_ubyte,
            ctypes.c_ubyte,
            ctypes.POINTER(WINUSB_PIPE_INFORMATION),
        ]
        self.winusb.WinUsb_QueryPipe.restype = wintypes.BOOL

        self.winusb.WinUsb_SetPipePolicy.argtypes = [
            ctypes.c_void_p,
            ctypes.c_ubyte,
            wintypes.ULONG,
            wintypes.ULONG,
            ctypes.c_void_p,
        ]
        self.winusb.WinUsb_SetPipePolicy.restype = wintypes.BOOL

        self.winusb.WinUsb_WritePipe.argtypes = [
            ctypes.c_void_p,
            ctypes.c_ubyte,
            ctypes.c_void_p,
            wintypes.ULONG,
            ctypes.POINTER(wintypes.ULONG),
            ctypes.c_void_p,
        ]
        self.winusb.WinUsb_WritePipe.restype = wintypes.BOOL

        self.winusb.WinUsb_ReadPipe.argtypes = [
            ctypes.c_void_p,
            ctypes.c_ubyte,
            ctypes.c_void_p,
            wintypes.ULONG,
            ctypes.POINTER(wintypes.ULONG),
            ctypes.c_void_p,
        ]
        self.winusb.WinUsb_ReadPipe.restype = wintypes.BOOL

    def __enter__(self) -> "WB32ReadOnlyDFU":
        h = self.kernel32.CreateFileW(
            self.device_path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
            None,
        )
        if h == INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            raise OSError(f"CreateFileW falló (Win32 error {err}) en {self.device_path}")
        self.file_handle = h

        uh = ctypes.c_void_p(0)
        if not self.winusb.WinUsb_Initialize(self.file_handle, ctypes.byref(uh)):
            err = ctypes.get_last_error()
            self.kernel32.CloseHandle(self.file_handle)
            self.file_handle = INVALID_HANDLE_VALUE
            raise OSError(f"WinUsb_Initialize falló (Win32 error {err})")
        self.usb_handle = uh

        # Validar interfaz y configurar timeouts en EP OUT 0x01 e EP IN 0x81
        idesc = USB_INTERFACE_DESCRIPTOR()
        if not self.winusb.WinUsb_QueryInterfaceSettings(
            self.usb_handle, 0, ctypes.byref(idesc)
        ):
            raise OSError(f"WinUsb_QueryInterfaceSettings falló ({ctypes.get_last_error()})")

        if idesc.bInterfaceClass != 0xFF or idesc.bInterfaceSubClass != 0xFF:
            raise RuntimeError(
                f"Interfaz inesperada: class=0x{idesc.bInterfaceClass:02X}, "
                f"subclass=0x{idesc.bInterfaceSubClass:02X} (se esperaba 0xFF/0xFF)"
            )

        pipes = []
        for idx in range(idesc.bNumEndpoints):
            pinfo = WINUSB_PIPE_INFORMATION()
            if self.winusb.WinUsb_QueryPipe(self.usb_handle, 0, idx, ctypes.byref(pinfo)):
                pipes.append(pinfo.PipeId)

        if EP_BULK_OUT not in pipes or EP_BULK_IN not in pipes:
            raise RuntimeError(f"Endpoints esperados 0x01/0x81 no encontrados: {pipes}")

        timeout = wintypes.ULONG(TRANSFER_TIMEOUT_MS)
        for ep in (EP_BULK_OUT, EP_BULK_IN):
            self.winusb.WinUsb_SetPipePolicy(
                self.usb_handle,
                ep,
                PIPE_TRANSFER_TIMEOUT,
                ctypes.sizeof(timeout),
                ctypes.byref(timeout),
            )
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.usb_handle and self.usb_handle.value:
            self.winusb.WinUsb_Free(self.usb_handle)
            self.usb_handle = ctypes.c_void_p(0)
        if self.file_handle != INVALID_HANDLE_VALUE:
            self.kernel32.CloseHandle(self.file_handle)
            self.file_handle = INVALID_HANDLE_VALUE

    def _xfer(self, cmd: bytes) -> bytes:
        # Guarda de seguridad dura: bloquear cualquier opcode distinto de GET_INFO / READ / RESET
        if not cmd or cmd[0] not in (CMD_GET_INFO, CMD_READ, CMD_RESET):
            raise PermissionError(
                f"BLOQUEADO POR SEGURIDAD: opcode 0x{cmd[0]:02X} no permitido en modo solo lectura."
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

        rx_buf = ctypes.create_string_buffer(READ_BUFFER_SIZE)
        read_len = wintypes.ULONG(0)
        ok = self.winusb.WinUsb_ReadPipe(
            self.usb_handle, EP_BULK_IN, rx_buf, READ_BUFFER_SIZE, ctypes.byref(read_len), None
        )
        if not ok:
            raise OSError(f"WinUsb_ReadPipe falló (err={ctypes.get_last_error()})")

        return rx_buf.raw[: read_len.value]

    def get_info(self) -> dict:
        resp = self._xfer(bytes([CMD_GET_INFO, 0x00]))
        if len(resp) < 3 or resp[1] != CMD_BACK_SUCCESS:
            status = resp[1] if len(resp) > 1 else -1
            raise RuntimeError(f"CMD_GET_INFO falló (len={len(resp)}, status=0x{status:02X})")
        data_len = resp[2]
        info = resp[3 : 3 + data_len]
        if len(info) < 13:
            raise RuntimeError(f"CMD_GET_INFO devolvió solo {len(info)} bytes: {info.hex()}")
        bt_ver = info[0]
        chip_id, flash_size, sram_size = struct.unpack_from("<III", info, 1)
        return {
            "bootloader_version": f"{bt_ver >> 4}.{bt_ver & 0x0F}",
            "chip_id": chip_id,
            "flash_size": flash_size,
            "sram_size": sram_size,
        }

    def read_chunk(self, addr: int, count: int) -> bytes:
        if not (1 <= count <= READ_CHUNK_SIZE):
            raise ValueError("count debe estar entre 1 y 256")
        cmd = struct.pack("<4BIH", CMD_READ, 0x00, 0x00, 0x00, addr, count)
        resp = self._xfer(cmd)
        if len(resp) < 2:
            raise RuntimeError(f"Respuesta corta en CMD_READ @ 0x{addr:08X} (len={len(resp)})")
        status = resp[1]
        if status == CMD_BACK_READ_PROTECT:
            raise ReadProtectedError(
                f"El microcontrolador respondió 0x1A (CMD_BACK_READ_PROTECT) al leer 0x{addr:08X}. "
                "La protección de lectura está ACTIVA. Operación detenida sin modificar la memoria."
            )
        if status != CMD_BACK_SUCCESS:
            raise RuntimeError(f"CMD_READ falló en 0x{addr:08X} (status=0x{status:02X})")
        data = resp[2 : 2 + count]
        if len(data) != count:
            raise RuntimeError(
                f"CMD_READ @ 0x{addr:08X} devolvió {len(data)} bytes en lugar de {count}"
            )
        return data

    def read_flash(self, start_addr: int, total_size: int, label: str = "") -> bytes:
        out = bytearray()
        offset = 0
        while offset < total_size:
            chunk = min(READ_CHUNK_SIZE, total_size - offset)
            out.extend(self.read_chunk(start_addr + offset, chunk))
            offset += chunk
            if offset % (16 * 1024) == 0 or offset == total_size:
                pct = offset * 100 // total_size
                print(f"  {label} {offset:6d} / {total_size} bytes ({pct:3d}%)", flush=True)
        return bytes(out)

    def soft_reset(self, delay_ms: int = 500) -> None:
        cmd = struct.pack("<4BI", CMD_RESET, 0x00, 0x00, 0x00, delay_ms)
        resp = self._xfer(cmd)
        if len(resp) != 2 or resp[1] != CMD_BACK_SUCCESS:
            raise RuntimeError(f"CMD_RESET falló: {resp.hex()}")


# ---------------------------------------------------------------------------
# Resumen rápido del binario volcado
# ---------------------------------------------------------------------------
def summarize_dump(blob: bytes) -> None:
    msp, reset, nmi = struct.unpack_from("<III", blob, 0)
    print(f"  MSP=0x{msp:08X}, Reset=0x{reset:08X}, NMI/Default=0x{nmi:08X}")
    idx = blob.find(b"\x2d\x34\xcf\xe4")
    if idx >= 8 and blob[idx - 8] == 0x12 and blob[idx - 7] == 0x01:
        vid, pid, bcd = struct.unpack_from("<HHH", blob, idx)
        print(f"  USB Descriptor encontrado @ 0x{DEFAULT_FLASH_ADDR + idx - 8:08X}: VID=0x{vid:04X}, PID=0x{pid:04X}, bcdDevice=0x{bcd:04X}")
    for m in re.finditer(rb"(?:build date:[^\x00]{1,40}|bts lib version:[^\x00]{1,30})", blob):
        print(f"  Cadena @ 0x{DEFAULT_FLASH_ADDR + m.start():08X}: {m.group().decode('ascii', 'replace')}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(
        description="Herramienta WB32-DFU de ESTRICTA SOLO LECTURA (sin erase/write)."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--check",
        action="store_true",
        help="Comprobación pasiva en Windows (no envía ningún paquete USB).",
    )
    group.add_argument(
        "--probe",
        action="store_true",
        help="Consulta CMD_GET_INFO y prueba leer 16 bytes en 0x08000000.",
    )
    group.add_argument(
        "--dump",
        metavar="ARCHIVO.bin",
        help="Realiza 2 lecturas completas de Flash, verifica SHA-256 idéntico y guarda la copia.",
    )
    group.add_argument(
        "--reset",
        action="store_true",
        help="Envía CMD_RESET (0x83) para salir del modo DFU hacia el firmware normal.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Permite sobrescribir el archivo de salida en --dump.",
    )
    args = parser.parse_args()

    print("=== WB32-DFU Read-Only Tool (SOLO GET_INFO / READ / RESET) ===")
    path, reg_entries = discover_winusb_dfu_path()

    if args.check:
        norm_entries = inspect_registry_usb(0x342D, 0xE4CF)
        print(f"Teclado normal 342D:E4CF en registro: {len(norm_entries)} instancia(s)")
        print(f"Bootloader DFU 342D:DFA0 en registro: {len(reg_entries)} instancia(s)")
        for e in reg_entries:
            print(
                f"  - Instancia={e['instance']} | Service={e['service']} | "
                f"GUIDs={e['guids']}"
            )
        if path:
            print(f"[OK] Interfaz WinUSB activa detectada para 342D:DFA0:\n  {path}")
            return 0
        usb_present = find_device_interface_paths(
            "{A5DCBF10-6530-11D2-901F-00C04FB951ED}", WB32_DFU_VID, WB32_DFU_PID
        )
        if usb_present:
            print("[AVISO] 342D:DFA0 está conectado por USB, pero NO tiene interfaz WinUSB activa.")
            print("        Instala el driver WinUSB para 'WB Device in DFU Mode' (342D:DFA0) con Zadig.")
            return 2
        print("[INFO] Ningún dispositivo WB32-DFU (342D:DFA0) conectado actualmente.")
        return 1

    if not path:
        print("[ERROR] No se encontró interfaz WinUSB activa para 342D:DFA0.")
        print("        Ejecuta primero --check con el teclado en modo DFU.")
        return 2

    if args.dump and os.path.exists(args.dump) and not args.force:
        print(f"[ERROR] El archivo ya existe: {args.dump} (usa --force o elige otro nombre).")
        return 3

    try:
        with WB32ReadOnlyDFU(path) as dfu:
            if args.reset:
                dfu.soft_reset(500)
                print("[OK] CMD_RESET enviado. El teclado volverá a modo normal en ~0,5 s.")
                return 0

            info = dfu.get_info()
            print(f"  Bootloader : v{info['bootloader_version']}")
            print(f"  Chip ID    : 0x{info['chip_id']:08X}")
            print(f"  Flash size : {info['flash_size']} bytes ({info['flash_size'] // 1024} KB)")
            print(f"  SRAM size  : {info['sram_size']} bytes ({info['sram_size'] // 1024} KB)")

            print("Probando lectura segura de 16 bytes en 0x08000000...")
            sample = dfu.read_chunk(DEFAULT_FLASH_ADDR, 16)
            print(f"  [OK] Primeros 16 bytes: {sample.hex(' ')}")
            print("  -> Read Protection NO está activa. La Flash es legible.")

            if args.probe:
                return 0

            flash_size = info["flash_size"]
            print(f"Iniciando volcado verificable (2 pasadas completas de {flash_size // 1024} KB)...")
            pass1 = dfu.read_flash(DEFAULT_FLASH_ADDR, flash_size, label="[Pasada 1/2]")
            sha1 = hashlib.sha256(pass1).hexdigest()
            print(f"  SHA-256 Pasada 1: {sha1}")

            pass2 = dfu.read_flash(DEFAULT_FLASH_ADDR, flash_size, label="[Pasada 2/2]")
            sha2 = hashlib.sha256(pass2).hexdigest()
            print(f"  SHA-256 Pasada 2: {sha2}")

            if pass1 != pass2:
                print("[ERROR] Las dos lecturas NO coinciden byte a byte. No se guarda el archivo.")
                return 4

            os.makedirs(os.path.dirname(os.path.abspath(args.dump)), exist_ok=True)
            with open(args.dump, "wb") as f:
                f.write(pass1)
            print(f"[OK] Copia verificada guardada en: {args.dump}")
            summarize_dump(pass1)
            return 0

    except ReadProtectedError as e:
        print(f"\n[PROTEGIDO] {e}")
        print("            No se ha borrado ni modificado nada en el teclado.")
        return 10
    except Exception as e:
        print(f"\n[ERROR] {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
