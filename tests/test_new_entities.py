"""Test yearly usage, filter details and the filter reset buttons."""
from __future__ import annotations

from datetime import UTC, date, datetime

import pytest
from homeassistant.const import ATTR_ENTITY_ID
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er

from custom_components.aquatru.api import AquaTruApiError, AquaTruAuthError

ACTIONS = "v1/user/purifiers/dev/actions"
STATS = "v1/user/purifiers/dev/statistic"
BUTTONS = {
    "reset_filter_pre": "resetPreFilter",
    "reset_filter_ro": "resetRevFilter",
    "reset_filter_voc": "resetVocFilter",
    "reset_filter_voc_ph": "resetVocPhFilter",
}


# --- yearly usage -----------------------------------------------------------------------------


@pytest.mark.parametrize(("now", "usage"), [("2026-12-23 18:00:00+00:00", 294), ("2027-01-02 18:00:00+00:00", 0)])
async def test_yearly_usage(client, fake_api, freezer, now, usage):
    """This year's usage is shown, and a new year starts at zero."""
    freezer.move_to(now)
    fake_api.on("GET", STATS, (200, [{"period": "2025", "amount": "11"}, {"period": "2026", "amount": "294"}]))
    data = await client.async_get_device_data("dev")
    assert data.yearly_usage == usage
    assert fake_api.calls[-1]["query"] == "amount=5&timePeriod=year"


async def test_yearly_usage_sensor(hass, mock_device_data, coordinator):
    """The yearly sensor sits next to the other usage sensors."""
    state = hass.states.get("sensor.test_aquatru_yearly_water_usage")
    assert float(state.state) == pytest.approx(294 * 3.785411784, abs=0.5)
    assert state.attributes["device_class"] == "water"


# --- filter details ---------------------------------------------------------------------------


@pytest.mark.parametrize(("is_voc_ph", "expected"), [(False, "standard"), (True, "ph_plus"), (None, "unknown")])
async def test_voc_filter_type(hass, mock_device_data, coordinator, is_voc_ph, expected):
    """The VOC filter type follows the purifier's own setting."""
    coordinator.data.is_voc_ph = is_voc_ph
    coordinator.async_update_listeners()
    await hass.async_block_till_done()
    assert hass.states.get("sensor.test_aquatru_voc_filter_type").state == expected


async def test_voc_filter_type_is_unknown_when_not_reported(client):
    """A purifier that doesn't say which filter it has isn't assumed to have the standard one."""
    assert (await client.async_get_device_data("dev")).is_voc_ph is None


async def test_purchase_date_is_the_local_day(hass, coordinator):
    """The purchase moment is stored in UTC, but the day is the one at home."""
    await hass.config.async_set_time_zone("America/Toronto")
    coordinator.data.purchase_date = datetime(2025, 5, 10, 1, 0, tzinfo=UTC)
    coordinator.async_update_listeners()
    await hass.async_block_till_done()
    assert hass.states.get("sensor.test_aquatru_purchase_date").state == date(2025, 5, 9).isoformat()


# --- filter reset -----------------------------------------------------------------------------


async def test_reset_request(client, fake_api, caplog):
    """A reset is one POST. The service confirms it with an empty 204."""
    await client.async_login()
    fake_api.on("POST", ACTIONS, (204, None))

    await client.async_reset_filter("dev", "resetPreFilter")

    assert fake_api.paths()[-1] == f"POST {ACTIONS}"
    assert fake_api.calls[-1]["json"] == {"action": "resetPreFilter"}
    assert "Failed to parse" not in caplog.text


async def test_refused_reset_is_reported(client, fake_api):
    """A refused reset must not look like a success."""
    await client.async_login()
    fake_api.on("POST", ACTIONS, (400, {"message": "no"}))
    with pytest.raises(AquaTruApiError):
        await client.async_reset_filter("dev", "resetPreFilter")


async def test_buttons_are_off_by_default(hass, config_entry, coordinator):
    """Nobody can reset a filter without turning the button on first."""
    entries = er.async_entries_for_config_entry(er.async_get(hass), config_entry.entry_id)
    buttons = [e for e in entries if e.domain == "button"]
    assert {e.unique_id for e in buttons} == {f"test-device-id-123_{key}" for key in BUTTONS}
    assert all(e.disabled_by is er.RegistryEntryDisabler.INTEGRATION for e in buttons)


async def enable_button(hass, config_entry, key: str) -> str:
    """Turn a button on and return its entity ID."""
    registry = er.async_get(hass)
    entity_id = registry.async_get_entity_id("button", "aquatru", f"test-device-id-123_{key}")
    registry.async_update_entity(entity_id, disabled_by=None)
    await hass.config_entries.async_reload(config_entry.entry_id)
    await hass.async_block_till_done()
    return entity_id


@pytest.mark.parametrize(("key", "action"), BUTTONS.items())
async def test_each_button_resets_its_own_filter(hass, config_entry, coordinator, mock_coordinator_api,
                                                 key, action):
    """Each button sends the action for its filter, and nothing else."""
    entity_id = await enable_button(hass, config_entry, key)
    mock_coordinator_api.async_reset_filter.assert_not_called()

    await hass.services.async_call("button", "press", {ATTR_ENTITY_ID: entity_id}, blocking=True)
    mock_coordinator_api.async_reset_filter.assert_awaited_once_with("test-device-id-123", action)


@pytest.mark.parametrize("error", [AquaTruApiError("no"), AquaTruAuthError("no")])
async def test_failed_press_is_shown_to_the_user(hass, config_entry, coordinator, mock_coordinator_api, error):
    """A press that didn't work says so."""
    entity_id = await enable_button(hass, config_entry, "reset_filter_pre")
    mock_coordinator_api.async_reset_filter.side_effect = error
    with pytest.raises(HomeAssistantError):
        await hass.services.async_call("button", "press", {ATTR_ENTITY_ID: entity_id}, blocking=True)
