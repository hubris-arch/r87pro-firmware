# Royal Kludge R87Pro USB (`342D:E4CF`) — Stable Vial Firmware (`REV_0006`)

Firmware **Vial / QMK** personalizado y endurecido para el **Royal Kludge R87Pro USB (ISO Español)** con microcontrolador **Westberry WB32FQ95xC** (256 KB Flash / 36 KB SRAM).

> **EN:** Hardened wired-only **Vial/QMK** firmware fix for intermittent USB freezes on the **Royal Kludge R87Pro USB (`VID 342D`, `PID E4CF`, WB32FQ95xC)**. Removes inherited battery/wireless STOP LP4 deep-sleep code, enables hardware `IWDG` watchdog + fault auto-reset, upgrades debounce to `asym_eager_defer_pk` (0 ms press), adds plug-and-play **Vial + VialRGB** (no JSON upload needed), Spanish ISO **Caps Word**, optional hardware **SOCD (Snap Tap)**, and includes safe backup/flash tools + factory `REV_0004` dump.

---

## Causa raíz de los bloqueos en el firmware de fábrica (`REV_0004`)

El firmware original de Royal Kludge hereda la pila inalámbrica y el ahorro de energía agresivo de sus modelos con batería en un teclado **solo USB por cable**:

1. **Sin Watchdog (`IWDG`/`WWDG`) y `HardFault` en bucle infinito:** cualquier bloqueo deja el teclado muerto hasta desenchufar el cable.
2. **Modo STOP profundo LP4 (`__WFI`) activo en USB** con `lpwr_is_allow_timeout_hook() == true` y bug `(0x01UL < j)` en `lpwr_wb32.c:228` (debería ser `<< j`) al limpiar interrupciones pendientes antes de dormir.
3. **Prioridad de interrupción USB al mínimo (`13`):** por debajo de SysTick, EXTI, UART3, SPI RGB y QSPI.
4. **Pulso Remote Wakeup al límite (`2 ms`)** y esperas bloqueantes (`wait_ms(1000)`).
5. **Bucle infinito en `UART3` (`module.c:253`):** reintenta comunicarse cada ~11 ms con un módulo inalámbrico inexistente.
6. **Bucle infinito en `usb_endpoint_in_send` (`usb_driver.c`)** cuando el bus USB deja de estar activo.
7. **`QK_BOOT` borraba la EEPROM/VIA** al entrar en DFU.

---

## Mejoras frente al firmware original (`REV_0004` vs. Vial `REV_0006`)

| Área | Original de fábrica (`REV_0004`) | Vial `REV_0006` |
|---|---|---|
| **Pila inalámbrica / sueño** | STOP profundo LP4 (`__WFI`), `UART3` en bucle cada ~11 ms, bug `(0x01UL < j)` en `lpwr_wb32.c` | Eliminados por completo (100 % USB cableado, 0 `UART3`, 0 `EXTI`) |
| **Recuperación ante fallos** | Sin Watchdog; `HardFault` en bucle infinito hasta desenchufar | `IWDG` hardware (4 s por `LSI 40 kHz`), `NVIC_SystemReset()` en fallos, supervisión USB y `usb_endpoint_in_send` acotado |
| **USB y reactivación** | IRQ prioridad `13` (mínima), Remote Wakeup `2 ms`, `wait_ms(1000)` bloqueante | IRQ prioridad `6`, Remote Wakeup `10 ms`, `suspend_wakeup_delay 200 ms`, polling `1000 Hz`, `NKRO` por defecto |
| **Latencia y debounce** | `sym_defer_g` global de `10 ms` (+10 ms al pulsar), `MATRIX_IO_DELAY 30 µs` | **`asym_eager_defer_pk` 6 ms** (**0 ms al pulsar**, 6 ms por tecla al soltar), `MATRIX_IO_DELAY 10 µs` |
| **Configurador y EEPROM** | Solo VIA v12 (requiere `.json` manual), EEPROM lógica `2 KB` | **Vial plug & play** sin JSON (`VialRGB`, 32 Tap Dance, 32 Combos, 32 Key Overrides, 32 Alt Repeat, Layer Lock, Repeat Key, QMK Settings en vivo), EEPROM lógica **`4 KB`** (8 KB Flash SPI) |
| **Productividad y gaming** | Sin funciones extra | **Caps Word** en doble `Shift Izq` adaptado a ISO Español (`Ñ`, `-→_`, indicador LED Caps, corregido bug upstream `CAPS_WORD_INVERT_ON_SHIFT`) + **SOCD / Snap Tap** opcional en `WASD` (`Fn+Impr Pant`, OFF por defecto) |
| **Matriz ISO y bugs** | Código GitHub / `.hex REV_0001` con `Enter`/`ç`/`Shift Dcho` intercambiados; desbordamiento en `rgb_record.c:218` | Matriz física ISO verificada 100 % contra el volcado real `REV_0004`; `rgb_record` eliminado |
| **Iluminación (122 LEDs)** | Teclas (`rgb_matrix`) y borde (`rgblight`) separados; LEDs Caps/Win y reset ligados al render RGB | **122 LEDs unificados** en `rgb_matrix` + `VialRGB` (blanco brillo medio `54/90` por defecto, 12 efectos con `Fn+rueda`), `LED_POWER_EN_PIN` sincronizado, Caps/Win y `Fn+Espacio (3 s)` operativos incluso con RGB apagado |
| **Bootloader y atajos** | `QK_BOOT` borraba EEPROM; atajos accidentales (`Fn+S` Mac, `Fn+Z`, `Fn+B`, grabación RGB, test) | `QK_BOOT` preserva EEPROM/Vial; atajos accidentales eliminados |
| **Tamaño en Flash** | `~76 210 B` | **`61 676 B`** (−19,1 %) |

---

## Atajos de teclado

### Iluminación y rueda

| Combinación | Función |
|---|---|
| Rueda (girar / pulsar) | Subir o bajar volumen / Silenciar |
| `Fn` + Rueda (girar) | Cambiar efecto RGB (anterior / siguiente, 12 efectos) |
| `Fn` + `Bloq Despl (ScrLk)` | Siguiente efecto RGB |
| `Fn` + `Inicio (Home)` | Cambiar color (blanco, rojo, amarillo, verde, cian, azul, violeta) |
| `Fn` + `↑` / `↓` | Subir / bajar brillo (parpadea 3 veces en flechas al llegar al límite) |
| `Fn` + `←` / `→` | Bajar / subir velocidad del efecto |
| `Fn` + `Retroceso (Backspace)` | Encender / apagar toda la iluminación (teclas + borde lateral) |

### Productividad, gaming, sistema y multimedia

| Combinación | Función |
|---|---|
| Doble toque rápido `Shift Izq` | Activar **Caps Word** (mayúsculas para una palabra; incluye `Ñ` y `-`→`_`) |
| `Fn` + `Impr Pant (PrtSc)` | Activar / desactivar **SOCD / Snap Tap** en `WASD` (verde = ON, rojo = OFF) |
| `Fn` + `Win` | Bloquear / desbloquear tecla Windows (indicador LED) |
| `Fn` + `F1` / `F2` / `F3` / `F4` | Mi PC / Navegador / Correo / Calculadora |
| `Fn` + `F5` / `F6` / `F7` / `F8` / `F9` | Reproductor / Stop / Anterior / Play-Pausa / Siguiente |
| `Fn` + `F10` / `F11` / `F12` | Silenciar / Bajar volumen / Subir volumen |
| `Fn` + `Re Pág (PgUp)` | Pausa (`Pause`) |
| `Fn` + `Espacio` (mantener 3 s) | Restablecer ajustes por defecto (blanco brillo medio + EEPROM Vial) |
| `Esc` + `Enter` (mantener ~2 s) | Combo de desbloqueo de seguridad cuando Vial lo solicite |
| `Fn` → mantener `Shift Dcho` → `Esc` | Entrar en modo DFU (`342D:DFA0`) sin borrar EEPROM |

---

## Contenido del repositorio

| Archivo | Descripción |
|---|---|
| `builds/R87Pro-ES-USB-REV0006-vial.bin` | Firmware Vial `REV_0006` listo para flashear (`61 676 B`, `SHA-256: 51e3c43de66af5aeaa61fdff0e4c42e0548ec1d354aed92b8c61ea1d172d9ef2`). |
| `backups/R87Pro-REV0004-original.bin` | Volcado íntegro de fábrica `REV_0004` (`256 KB`, `SHA-256: 58066d857da06a4919ab00e09b48b2d77528906ae20b00239c25dbe9d802c945`). |
| `patches/r87pro-rev0006-vial.patch` | Parche reproducible sobre `vial-kb/vial-qmk` (commit `dd43959a`). |
| `tools/wb32_readonly_dump.py` | Volcado estrictamente de solo lectura por WinUSB (evita el borrado automático de `wb32-dfu-updater` ante Read Protection). |
| `tools/wb32_flash_verified.py` | Flasheo y restauración verificados página a página + SHA-256 (bloquea escrituras fuera de `0x08000000..0x0803FFFF`). |

---

## Flasheo y restauración (Windows)

> **Nota:** Requiere Python 3 y asociar el driver **WinUSB** al dispositivo bootloader **`WB Device in DFU Mode` (`342D:DFA0`)** con [Zadig](https://zadig.akeo.ie/) (solo al dispositivo `342D:DFA0`, nunca al teclado normal `342D:E4CF`).

1. Entrar en modo DFU respetando el orden: mantener **`Fn`** → mantener **`Shift Dcho`** → pulsar **`Esc`**.
2. Hacer copia de seguridad antes de tocar nada:

```powershell
python tools\wb32_readonly_dump.py --check
python tools\wb32_readonly_dump.py --dump mi-backup.bin
```

3. Flashear el firmware **Vial** (sin `--yes-flash` solo valida la imagen sin escribir):

```powershell
python tools\wb32_flash_verified.py builds\R87Pro-ES-USB-REV0006-vial.bin --yes-flash
```

4. Restaurar el firmware de fábrica `REV_0004` si lo necesitas:

```powershell
python tools\wb32_flash_verified.py backups\R87Pro-REV0004-original.bin --yes-flash
```

---

## Configurar en Vial

- **Recomendado:** usar la app de escritorio oficial desde **[https://get.vial.today/](https://get.vial.today/)** (detecta `R87Pro` automáticamente sin ningún JSON).
- También funciona en **[https://vial.rocks/](https://vial.rocks/)** (en Chrome/Edge; cerrar `usevia.app` si estuviera abierta).
- Cuando Vial pida desbloquear cambios avanzados, mantén **`Esc + Enter`** durante ~2 segundos.

---

## Compilar desde código fuente

```bash
git clone -b vial https://github.com/vial-kb/vial-qmk.git
cd vial-qmk
git checkout dd43959a
git submodule update --init --depth 1 lib/chibios lib/chibios-contrib lib/lufa lib/printf
git apply /ruta/a/patches/r87pro-rev0006-vial.patch
qmk compile -kb royalkludge/r87pro_spanish_usb -km vial
```
