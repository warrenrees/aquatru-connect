"""Test error reporting, live MQTT updates and how they share the job with polling."""
from __future__ import annotations

import json
from datetime import timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import async_fire_time_changed

from custom_components.aquatru.api import (
    AquaTruApiError,
    AquaTruAuthError,
    AquaTruConnectionError,
)
from custom_components.aquatru.const import DEFAULT_SCAN_INTERVAL
from custom_components.aquatru.diagnostics import async_get_config_entry_diagnostics
from custom_components.aquatru.mqtt import AquaTruMqttClient

from .conftest import MAC_TOPIC

STATS = "v1/user/purifiers/dev/statistic"


# --- errors -----------------------------------------------------------------------------------


@pytest.mark.parametrize(("reply", "error"), [
    ((0, aiohttp.ClientError("offline")), AquaTruConnectionError),
    ((503, {"message": "down"}), AquaTruApiError),
])
async def test_outage_is_reported(client, fake_api, reply, error):
    """An outage raises instead of returning blank readings."""
    fake_api.on("GET", "v1/user/purifiers", reply)
    with pytest.raises(error):
        await client.async_get_device_data("dev")


async def test_lost_access_is_reported(client, fake_api):
    """A session that cannot be recovered raises instead of returning blank readings."""
    await client.async_login()
    fake_api.on("GET", "v1/user/purifiers", (401, {}))
    fake_api.on("POST", "v2/auth/refreshToken", (200, {"status": False}))
    fake_api.on("POST", "v2/auth/login", (401, {}))
    with pytest.raises(AquaTruAuthError):
        await client.async_get_device_data("dev")


async def test_missing_device_is_reported(client):
    """A purifier that left the account is an error, not a set of blank readings."""
    with pytest.raises(AquaTruApiError):
        await client.async_get_device_data("someone-elses")


async def test_failed_statistics_keep_the_other_readings(client, fake_api):
    """Statistics are extra: when only they fail, usage is unknown rather than zero."""
    fake_api.on("GET", STATS, (500, {"message": "down"}))
    data = await client.async_get_device_data("dev")
    assert data.tds_tap == 124
    assert data.daily_usage is None


# --- daily usage ------------------------------------------------------------------------------


async def test_daily_usage_is_zero_when_today_is_missing(client, fake_api, freezer):
    """The service leaves out days without usage."""
    freezer.move_to("2026-12-23 18:00:00+00:00")
    fake_api.on("GET", STATS, (200, [{"period": "2026-12-22", "amount": "1"}]))
    data = await client.async_get_device_data("dev")
    assert data.daily_usage == 0


async def test_daily_usage_uses_the_home_assistant_day(hass, client, fake_api, freezer):
    """Late evening at home is still today, even when it is tomorrow in UTC."""
    await hass.config.async_set_time_zone("America/Toronto")
    freezer.move_to("2026-12-23 03:00:00+00:00")  # 22:00 on the 22nd in Toronto
    fake_api.on("GET", STATS, (200, [{"period": "2026-12-22", "amount": "1"}]))
    data = await client.async_get_device_data("dev")
    assert data.daily_usage == 1


# --- MQTT messages ----------------------------------------------------------------------------


async def test_device_status_sets_offline(coordinator):
    """DEVICE-STATUS reports the purifier's connection as isOnline."""
    coordinator._on_mqtt_message(f"{MAC_TOPIC}/DEVICE-STATUS", {"body": {"isOnline": False}})
    assert coordinator.data.is_connected is False


@pytest.mark.parametrize(("event", "body"), [
    ("SENSOR-DATA", {"tdsTap": 200}),
    ("MCU-VERSION", {"mcuFirmware": "SW-V9"}),
])
async def test_messages_from_the_purifier_mean_it_is_online(coordinator, event, body):
    """A purifier that sends readings is online."""
    coordinator.data.is_connected = False
    coordinator._on_mqtt_message(f"{MAC_TOPIC}/{event}", {"body": body})
    assert coordinator.data.is_connected is True


async def test_firmware_versions_update_live(coordinator):
    """MCU-VERSION carries both versions in its body."""
    coordinator._on_mqtt_message(
        f"{MAC_TOPIC}/MCU-VERSION", {"body": {"mcuFirmware": "SW-V9", "wifiVersion": "33"}}
    )
    assert coordinator.data.mcu_version == "9"
    assert coordinator.data.wifi_version == "33"


# --- polling ----------------------------------------------------------------------------------


async def test_live_messages_do_not_postpone_polling(hass, freezer, coordinator, mock_coordinator_api):
    """Usage only comes from polling, so a busy purifier must not hold polling off."""
    polls = mock_coordinator_api.async_get_device_data
    before = polls.call_count
    for _ in range(7):  # 70 minutes with a message every 10
        freezer.tick(timedelta(minutes=10))
        coordinator._on_mqtt_message(f"{MAC_TOPIC}/SENSOR-DATA", {"body": {"tdsTap": 200}})
        async_fire_time_changed(hass, dt_util.utcnow())
        await hass.async_block_till_done()
    assert polls.call_count == before + 1


async def test_live_message_restores_availability(hass, coordinator, mock_coordinator_api):
    """Live readings are good even when the last poll failed."""
    mock_coordinator_api.async_get_device_data.side_effect = AquaTruConnectionError("down")
    await coordinator.async_refresh()
    assert hass.states.get("sensor.test_aquatru_tap_water_tds").state == "unavailable"

    coordinator._on_mqtt_message(f"{MAC_TOPIC}/SENSOR-DATA", {"body": {"tdsTap": 201}})
    await hass.async_block_till_done()
    assert hass.states.get("sensor.test_aquatru_tap_water_tds").state == "201"


async def test_dropped_mqtt_returns_to_fast_polling(coordinator, mock_mqtt_client):
    """When live updates stop, polling takes over again."""
    assert coordinator.mqtt_connected
    assert coordinator.update_interval > DEFAULT_SCAN_INTERVAL

    mock_mqtt_client.is_connected = False
    await coordinator.async_refresh()

    assert coordinator.mqtt_connected is False
    assert coordinator.update_interval == DEFAULT_SCAN_INTERVAL


async def test_dropped_mqtt_is_noticed_straight_away(hass, config_entry, mock_coordinator_api):
    """The coordinator polls as soon as the connection drops, not at the next poll."""
    with patch("custom_components.aquatru.coordinator.AquaTruMqttClient") as cls:
        mqtt = cls.return_value = AsyncMock()
        mqtt.async_connect.return_value = True
        mqtt.is_connected = True
        mqtt.credentials_expiration = None
        await hass.config_entries.async_setup(config_entry.entry_id)
        await hass.async_block_till_done()
        polls = mock_coordinator_api.async_get_device_data
        before = polls.call_count

        mqtt.is_connected = False
        cls.call_args.kwargs["on_connection_change"]()
        await hass.async_block_till_done()

    assert polls.call_count == before + 1
    assert config_entry.runtime_data.coordinator.update_interval == DEFAULT_SCAN_INTERVAL


async def test_mqtt_client_reports_drops_and_recovery(hass):
    """Connection changes reach the event loop from the AWS SDK's own thread."""
    changed = MagicMock()
    client = AquaTruMqttClient(device_mac="aabb", session=MagicMock(), on_connection_change=changed)
    client._loop = hass.loop

    await hass.async_add_executor_job(client._on_connection_interrupted, None, "error")
    await hass.async_block_till_done()
    assert changed.call_count == 1
    assert client.is_connected is False

    await hass.async_add_executor_job(client._on_connection_resumed, None, 0, True)
    await hass.async_block_till_done()
    assert changed.call_count == 2
    assert client.is_connected is True


async def test_failed_mqtt_start_is_cleaned_up_and_retried(hass, config_entry, mock_coordinator_api):
    """A failed start leaves nothing behind, and the next poll tries again."""
    with patch("custom_components.aquatru.coordinator.AquaTruMqttClient") as cls:
        mqtt = cls.return_value = AsyncMock()
        mqtt.async_connect.return_value = False
        mqtt.is_connected = False
        mqtt.credentials_expiration = None
        await hass.config_entries.async_setup(config_entry.entry_id)
        await hass.async_block_till_done()
        mqtt.async_disconnect.assert_awaited_once()

        await config_entry.runtime_data.coordinator.async_refresh()
        assert cls.call_count == 2


# --- diagnostics and filtration time ----------------------------------------------------------


@pytest.mark.parametrize("private", ["48:3f:da:a3:8c:99", "home-wifi"])
async def test_diagnostics_hide_network_details(hass, config_entry, coordinator, private):
    """The MAC address and Wi-Fi name stay out of files people post online."""
    result = await async_get_config_entry_diagnostics(hass, config_entry)
    assert private not in json.dumps(result, default=str)


async def test_filtration_time_is_not_a_running_total(hass, coordinator):
    """The purifier sets it back to zero, so it cannot be an ever-increasing total."""
    state = hass.states.get("sensor.test_aquatru_filtration_time")
    assert state.attributes["state_class"] == "measurement"
