"""Optional active GATT notification capture via Bleak.

LIMITATIONS: this connects to *one* device as a GATT client and receives only the
notifications/indications of characteristics it subscribes to. It does not sniff traffic of
other applications, and provides no HCI/L2CAP framing: ``raw_bytes`` is None and
``payload_bytes`` is the characteristic value delivered by the OS stack. Timestamps are host
receive times taken in this process, not controller or air timestamps.
"""

from __future__ import annotations

import asyncio
import contextlib
import threading
import time
from dataclasses import dataclass

from bt_analyzer.capture.base import Emit, ThreadedBackend
from bt_analyzer.models import DecodedField, DecodedLayer, Direction, PacketRecord


def bleak_available() -> tuple[bool, str]:
    try:
        import bleak  # noqa: F401
    except Exception as exc:  # noqa: BLE001
        return False, f"bleak not importable: {exc}"
    return True, ""


@dataclass
class ScanResult:
    address: str
    name: str | None
    rssi: int | None


async def _scan(timeout: float) -> list[ScanResult]:
    from bleak import BleakScanner

    found = await BleakScanner.discover(timeout=timeout, return_adv=True)
    return [ScanResult(addr, dev.name, adv.rssi) for addr, (dev, adv) in found.items()]


def scan(timeout: float = 5.0) -> list[ScanResult]:
    return asyncio.run(_scan(timeout))


class BleakNotifyBackend(ThreadedBackend):
    name = "bleak"

    def __init__(self, address: str, characteristics: list[str], queue_size: int = 20_000) -> None:
        super().__init__(queue_size=queue_size, overflow="drop")
        if not characteristics:
            raise ValueError("at least one characteristic UUID is required")
        self.address = address
        self.characteristics = characteristics

    def _run(self, emit: Emit, stop: threading.Event) -> None:
        ok, why = bleak_available()
        if not ok:
            raise RuntimeError(why)
        asyncio.run(self._main(emit, stop))

    async def _main(self, emit: Emit, stop: threading.Event) -> None:
        from bleak import BleakClient

        counter = 0
        source = f"bleak:{self.address}"

        def make_cb(uuid: str):
            def cb(_char, data: bytearray) -> None:
                nonlocal counter
                counter += 1
                payload = bytes(data)
                emit(
                    PacketRecord(
                        id=counter,
                        capture_timestamp_ns=time.time_ns(),
                        source=source,
                        interface=None,
                        direction=Direction.RX,
                        device_address=self.address,
                        connection_handle=None,
                        protocol="GATT_NOTIFY",
                        captured_length=len(payload),
                        original_length=None,
                        raw_bytes=None,
                        decoded_layers=[
                            DecodedLayer("GATT (Bleak)", uuid, [DecodedField("characteristic", uuid), DecodedField("value", payload.hex(" "), None, None)])
                        ],
                        payload_bytes=payload,
                        warnings=["Bleak: host receive timestamp; no HCI framing available"],
                        summary=f"Notification {uuid} len {len(payload)}",
                        stream_id=f"gatt/{uuid}",
                    )
                )

            return cb

        async with BleakClient(self.address) as client:
            for uuid in self.characteristics:
                await client.start_notify(uuid, make_cb(uuid))
            while not stop.is_set() and client.is_connected:
                await asyncio.sleep(0.1)
            if not client.is_connected:
                raise RuntimeError("device disconnected")
            for uuid in self.characteristics:
                with contextlib.suppress(Exception):
                    await client.stop_notify(uuid)
