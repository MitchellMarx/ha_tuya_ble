"""Reconfigure verification without changing an existing device's identity."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, cast

from homeassistant.components import bluetooth
from homeassistant.components.bluetooth import BluetoothServiceInfoBleak
from homeassistant.config_entries import (
    SOURCE_RECONFIGURE,
    ConfigEntry,
    ConfigFlowResult,
)
from homeassistant.const import CONF_ADDRESS
from homeassistant.core import HomeAssistant
import probatio

from . import _build_credentials_from_entry
from .cloud_drift import async_check_drift_after_login
from .config_flow_state import _consume_probe_result
from .const import CONF_LOCAL_KEY, CONF_SEC_KEY, CONF_UUID
from .tuya_ble import (
    TuyaBLEAdvertisementInfo,
    TuyaBLEIdentityRecord,
    decode_known_device_record,
    decode_tuya_ble_advertisement,
)

if TYPE_CHECKING:
    from .config_flow import TuyaBLEConfigFlow


def _known_device(
    hass: HomeAssistant, entry: ConfigEntry
) -> tuple[BluetoothServiceInfoBleak, TuyaBLEAdvertisementInfo] | None:
    """Return a configured FD50 device seen without its scan response.

    The encrypted identity only arrives in the scan response, which a weak
    signal often loses. The entry already holds that identity.
    """
    discovery = bluetooth.async_last_service_info(
        hass, entry.data[CONF_ADDRESS], connectable=True
    )
    if discovery is None:
        return None
    record = decode_known_device_record(discovery.advertisement)
    if not isinstance(record, TuyaBLEIdentityRecord):
        return None
    return discovery, TuyaBLEAdvertisementInfo(
        product_id=None,
        uuid=entry.data[CONF_UUID],
        is_bound=record.is_bound,
        protocol_version=record.protocol_version,
        security_v2=record.security_v2,
        security_v2_enabled=record.security_v2_enabled,
        shared=record.shared,
    )


class _ReconfigureMixin:
    """Keep the form-stage scan/unload lifecycle under the setup lock."""

    # The entry's key pair when the probe started, to detect a replacement.
    _reconfigure_keys: tuple[str, str | None] | None = None

    def _entry_keys(self) -> tuple[str, str | None]:
        """Return the reconfigured entry's current local and security keys."""
        flow = cast("TuyaBLEConfigFlow", self)
        data = flow._get_reconfigure_entry().data  # pylint: disable=protected-access
        return data[CONF_LOCAL_KEY], data.get(CONF_SEC_KEY)

    def _record_reconfigure_keys(self) -> None:
        """Remember the entry's key pair before a Reconfigure probe starts."""
        self._reconfigure_keys = self._entry_keys()

    def _reconfigure_keys_changed(self) -> bool:
        """Return whether the entry's keys changed while Reconfigure probed.

        The options flow can replace the key pair while verification runs; the
        probe's profile and login then belong to the old pair and are not saved.
        """
        flow = cast("TuyaBLEConfigFlow", self)
        if flow.source != SOURCE_RECONFIGURE or self._reconfigure_keys is None:
            return False
        return self._entry_keys() != self._reconfigure_keys

    def _begin_reconfigure_probe(self) -> None:
        """Drop a staged mobile pair for replaced keys, then record the new pair."""
        if self._reconfigure_keys_changed():
            # A staged mobile pair belongs to the keys it replaced.
            self._discard_staged_mobile_keys()
        self._record_reconfigure_keys()

    def _discard_staged_mobile_keys(self) -> None:
        """Forget a mobile key pair staged for an entry whose keys were replaced."""
        flow = cast("TuyaBLEConfigFlow", self)
        flow._mobile_staged_credentials = None  # pylint: disable=protected-access
        flow._mobile_keys_imported = False  # pylint: disable=protected-access

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Verify compatibility for an existing entry without changing entity IDs."""
        flow = cast("TuyaBLEConfigFlow", self)
        await async_check_drift_after_login(
            flow.hass,
            flow._get_reconfigure_entry().options,  # pylint: disable=protected-access
        )
        async with flow._setup_lock:  # pylint: disable=protected-access
            return await self._async_reconfigure_locked(user_input)

    async def _async_reconfigure_locked(
        self, user_input: dict[str, Any] | None
    ) -> ConfigFlowResult:
        """Keep the task check and all awaited setup stages under one flow lock."""
        flow = cast("TuyaBLEConfigFlow", self)
        flow._abort_if_flow_removed()  # pylint: disable=protected-access
        errors: dict[str, str] = {}
        if flow._probe_error is not None:  # pylint: disable=protected-access
            errors["base"], flow._probe_error = flow._probe_error, None  # pylint: disable=protected-access
        if flow._probe_task is not None:  # pylint: disable=protected-access
            return await flow.async_step_probe()
        if user_input is not None:
            entry = flow._get_reconfigure_entry()  # pylint: disable=protected-access
            await flow.async_set_unique_id(entry.unique_id)
            flow._abort_if_flow_removed()  # pylint: disable=protected-access
            flow._abort_if_unique_id_mismatch()  # pylint: disable=protected-access
            discovery: BluetoothServiceInfoBleak | None
            advertisement: TuyaBLEAdvertisementInfo | None
            if (known := _known_device(flow.hass, entry)) is not None:
                discovery, advertisement = known
            else:
                discovery = await flow._async_scan_device(entry.data[CONF_ADDRESS])  # pylint: disable=protected-access
                advertisement = (
                    None
                    if discovery is None
                    else decode_tuya_ble_advertisement(discovery.advertisement)
                )
            flow._abort_if_flow_removed()  # pylint: disable=protected-access
            if discovery is None:
                errors["base"] = "bluetooth_scan_failed"
            elif advertisement is None:
                errors["base"] = "identity_not_decoded"
            elif advertisement.protocol_version != 4:
                return flow.async_abort(reason="unsupported_device")
            elif not await flow.hass.config_entries.async_unload(entry.entry_id):
                flow._abort_if_flow_removed()  # pylint: disable=protected-access
                errors["base"] = "v4_verification_failed"
            else:
                flow._reconfigure_unloaded = True  # pylint: disable=protected-access
                if flow._flow_removed:  # pylint: disable=protected-access
                    await flow._async_restore_entry()  # pylint: disable=protected-access
                    flow._abort_if_flow_removed()  # pylint: disable=protected-access
                flow._probe_source_step = "reconfigure"  # pylint: disable=protected-access
                flow._probe_discovery = discovery  # pylint: disable=protected-access
                flow._probe_advertisement = advertisement  # pylint: disable=protected-access
                probe = flow._async_verify_v4  # pylint: disable=protected-access
                self._begin_reconfigure_probe()
                credentials = (
                    flow._mobile_staged_credentials  # pylint: disable=protected-access
                    or _build_credentials_from_entry(entry)
                )
                flow._probe_task = flow.hass.async_create_task(  # pylint: disable=protected-access
                    probe(discovery, credentials)
                )
                flow._probe_task.add_done_callback(_consume_probe_result)  # pylint: disable=protected-access
                return await flow.async_step_probe()
        return flow.async_show_form(
            step_id="reconfigure", data_schema=probatio.Schema({}), errors=errors
        )
