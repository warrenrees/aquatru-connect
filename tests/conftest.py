"""Fixtures for AquaTru tests."""
from __future__ import annotations

from collections.abc import Generator
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.aquatru.api import (
    AquaTruApiClient,
    AquaTruDevice,
    AquaTruDeviceData,
)
from custom_components.aquatru.const import DOMAIN

# Import pytest-homeassistant-custom-component fixtures
pytest_plugins = "pytest_homeassistant_custom_component"


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    """Enable loading of the custom integration in all tests."""
    yield


@pytest.fixture
def mock_device() -> AquaTruDevice:
    """Create a mock AquaTru device."""
    return AquaTruDevice(
        device_id="test-device-id-123",
        name="Test AquaTru",
        model="Classic Smart",
        serial_number="SN123456",
        mac_address="48:3f:da:a3:8c:99",
        location="Kitchen",
        is_connected=True,
    )


@pytest.fixture
def mock_device_data() -> AquaTruDeviceData:
    """Create mock device data."""
    return AquaTruDeviceData(
        device_id="test-device-id-123",
        mac_address="48:3f:da:a3:8c:99",
        tds_tap=200,
        tds_clean=10,
        filter_pre_life=80,
        filter_ro_life=70,
        filter_voc_life=60,
        is_connected=True,
        is_filtering=False,
        is_clean_tank_full=False,
        is_tap_removed=False,
        is_tap_near_end=False,
        is_clean_removed=False,
        is_purifier_synced=True,
        is_cover_up=False,
        daily_usage=1.5,
        weekly_usage=10.0,
        monthly_usage=40.0,
        yearly_usage=294.0,
        total_usage=500.0,
        filtration_time=3600,
        money_saved=150.0,
        bottles_saved=1000,
        wifi_version="1.0.0",
        mcu_version="2.0.0",
        connection_name="home-wifi",
    )


@pytest.fixture
def mock_api_client(mock_device: AquaTruDevice, mock_device_data: AquaTruDeviceData):
    """Create a mock API client."""
    with patch(
        "custom_components.aquatru.config_flow.AquaTruApiClient"
    ) as mock_client_class:
        mock_client = AsyncMock()
        mock_client.async_login = AsyncMock(return_value=True)
        mock_client.async_get_devices = AsyncMock(return_value=[mock_device])
        mock_client.async_get_device_data = AsyncMock(return_value=mock_device_data)
        mock_client.async_get_settings = AsyncMock(return_value=None)
        mock_client.close = AsyncMock()
        mock_client.access_token = "test-access-token"
        mock_client_class.return_value = mock_client
        yield mock_client


@pytest.fixture
def mock_coordinator_api(mock_device_data: AquaTruDeviceData):
    """Create a mock API client for coordinator."""
    with patch(
        "custom_components.aquatru.coordinator.AquaTruApiClient"
    ) as mock_client_class:
        mock_client = AsyncMock()
        mock_client.async_login = AsyncMock(return_value=True)
        mock_client.async_get_device_data = AsyncMock(return_value=mock_device_data)
        mock_client.async_get_settings = AsyncMock(return_value=None)
        mock_client.close = AsyncMock()
        mock_client.access_token = "test-access-token"
        mock_client_class.return_value = mock_client
        yield mock_client


@pytest.fixture
def mock_setup_entry() -> Generator[AsyncMock, None, None]:
    """Override async_setup_entry."""
    with patch(
        "custom_components.aquatru.async_setup_entry", return_value=True
    ) as mock_setup:
        yield mock_setup


@pytest.fixture
def mock_mqtt_client():
    """Create a mock MQTT client."""
    with patch(
        "custom_components.aquatru.coordinator.AquaTruMqttClient"
    ) as mock_mqtt_class:
        mock_mqtt = AsyncMock()
        mock_mqtt.async_connect = AsyncMock(return_value=True)
        mock_mqtt.async_disconnect = AsyncMock()
        mock_mqtt.is_connected = True
        mock_mqtt.credentials_expiration = None
        mock_mqtt_class.return_value = mock_mqtt
        yield mock_mqtt


API_ROOT = "https://api.aquatruwater.com"
MAC_TOPIC = "aws/483fdaa38c99/event"


class FakeApi:
    """Stands in for the AquaTru HTTP service.

    Routes are keyed by (method, path without the query string). Each holds a list of
    (status, body) replies, and the last one repeats. A body that is an exception is raised.
    """

    NOT_JSON = object()

    def __init__(self) -> None:
        """Start with no routes and no recorded calls."""
        self.routes: dict[tuple[str, str], list[tuple[int, Any]]] = {}
        self.calls: list[dict[str, Any]] = []

    def on(self, method: str, path: str, *replies: tuple[int, Any]) -> None:
        """Set the replies for a route."""
        self.routes[(method, path)] = list(replies)

    def paths(self) -> list[str]:
        """Return 'METHOD path' for each call made, in order."""
        return [f"{call['method']} {call['path']}" for call in self.calls]

    def request(self, method: str, url: str, json=None, headers=None, timeout=None):
        """Mimic aiohttp.ClientSession.request."""
        path, _, query = url.removeprefix(f"{API_ROOT}/").partition("?")
        self.calls.append(
            {"method": method, "path": path, "query": query, "json": json, "headers": headers}
        )
        replies = self.routes[(method, path)]
        status, body = replies.pop(0) if len(replies) > 1 else replies[0]
        if isinstance(body, Exception):
            raise body
        response = AsyncMock()
        response.status = status
        if status == 204 or body is self.NOT_JSON:
            response.json = AsyncMock(side_effect=ValueError("not JSON"))
        else:
            response.json = AsyncMock(return_value=body)
        context = MagicMock()
        context.__aenter__ = AsyncMock(return_value=response)
        context.__aexit__ = AsyncMock(return_value=False)
        return context


@pytest.fixture
def fake_api() -> FakeApi:
    """Return a fake AquaTru service with a working sign-in and one purifier."""
    api = FakeApi()
    api.on("POST", "v2/auth/login", (200, {
        "status": True,
        "data": {"accessToken": "login-token", "refreshToken": "login-refresh"},
    }))
    api.on("POST", "v2/auth/refreshToken", (200, {
        "status": True, "data": {"accessToken": "refreshed-token"},
    }))
    api.on("GET", "v1/user/purifiers", (200, [{
        "id": "dev", "name": "Kitchen", "modelNumber": "AD2020",
        "macAddress": "48:3f:da:a3:8c:99", "tdsTap": 124, "connectionStatus": "connected",
    }]))
    api.on("GET", "v1/user/purifiers/dev/statistic", (200, []))
    return api


@pytest.fixture
def client(fake_api: FakeApi) -> AquaTruApiClient:
    """Return a real API client wired to the fake service."""
    session = MagicMock()
    session.closed = False
    session.request = fake_api.request
    return AquaTruApiClient("5551234567", "testpassword", "US", session=session)


@pytest.fixture
def config_entry(hass) -> MockConfigEntry:
    """Return a config entry that has been added to Home Assistant."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="Test AquaTru",
        unique_id="5551234567",
        data={
            "phone": "5551234567",
            "password": "testpassword",
            "country_code": "US",
            "device_id": "test-device-id-123",
            "device_name": "Test AquaTru",
            "device_mac": "48:3f:da:a3:8c:99",
        },
    )
    entry.add_to_hass(hass)
    return entry


@pytest.fixture
async def coordinator(hass, config_entry, mock_coordinator_api, mock_mqtt_client):
    """Return the coordinator of a loaded entry with MQTT connected."""
    assert await hass.config_entries.async_setup(config_entry.entry_id)
    await hass.async_block_till_done()
    return config_entry.runtime_data.coordinator
