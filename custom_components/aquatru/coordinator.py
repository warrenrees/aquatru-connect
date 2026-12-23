"""Data update coordinator for AquaTru.

Architecture Overview
--------------------
This module coordinates data updates between the API client, MQTT client,
and Home Assistant entities. It serves as the central hub for device state.

Update Strategy:
    - Primary: MQTT real-time updates (when connected)
    - Fallback: HTTP API polling (every 10 minutes normally, hourly with MQTT)

MQTT Integration:
    - Attempts MQTT connection after first successful API poll
    - Receives real-time sensor data and device status updates
    - Reduces polling frequency when MQTT is active

Error Handling:
    - Tracks consecutive API failures
    - Creates repair issues after repeated failures
    - Auth errors trigger re-authentication flow

See Also:
    - api.py: HTTP client for AquaTru cloud API
    - mqtt.py: Real-time updates via AWS IoT
    - sensor.py, binary_sensor.py: Entity implementations
"""
from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_PASSWORD
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.issue_registry import (
    IssueSeverity,
    async_create_issue,
    async_delete_issue,
)
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import (
    AquaTruApiClient,
    AquaTruApiError,
    AquaTruAuthError,
    AquaTruConnectionError,
    AquaTruDeviceData,
)
from .const import (
    CONF_COUNTRY_CODE,
    CONF_DEVICE_ID,
    CONF_DEVICE_MAC,
    CONF_DEVICE_MODEL,
    CONF_DEVICE_NAME,
    CONF_PHONE,
    CONNECTION_FAILURE_THRESHOLD,
    DEFAULT_COUNTRY_CODE,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
    MQTT_FALLBACK_SCAN_INTERVAL,
    STORAGE_VERSION,
)
from .mqtt import (
    AquaTruMqttClient,
    AwsIotSettings,
    parse_device_status,
    parse_mcu_version,
    parse_sensor_data,
)

_LOGGER = logging.getLogger(__name__)

# Issue IDs
ISSUE_CONNECTION_FAILED = "connection_failed"


def session_store(hass: HomeAssistant, entry_id: str) -> Store[dict[str, Any]]:
    """Return the store that keeps the sign-in session across restarts."""
    return Store(hass, STORAGE_VERSION, f"{DOMAIN}.{entry_id}", private=True)


class AquaTruDataUpdateCoordinator(DataUpdateCoordinator[AquaTruDeviceData]):
    """Class to manage fetching AquaTru data from the API."""

    config_entry: ConfigEntry

    def __init__(
        self,
        hass: HomeAssistant,
        entry: ConfigEntry,
    ) -> None:
        """Initialize the coordinator."""
        # Don't use HA's shared session - it uses aiodns which has DNS timeout issues
        # on some devices (e.g., Home Assistant Yellow). Let API client create its own
        # session with ThreadedResolver for reliable DNS resolution.
        self.client = AquaTruApiClient(
            phone=entry.data[CONF_PHONE],
            password=entry.data[CONF_PASSWORD],
            country_code=entry.data.get(CONF_COUNTRY_CODE, DEFAULT_COUNTRY_CODE),
            on_session_update=self._async_save_session,
        )
        self._phone = entry.data[CONF_PHONE]
        self._session_store = session_store(hass, entry.entry_id)
        self.device_id = entry.data[CONF_DEVICE_ID]
        self.device_name = entry.data.get(
            CONF_DEVICE_NAME, f"AquaTru {self.device_id[:8]}"
        )
        self.device_model = entry.data.get(CONF_DEVICE_MODEL)
        self.device_mac = entry.data.get(CONF_DEVICE_MAC)

        # MQTT client for real-time updates
        self._mqtt_client: AquaTruMqttClient | None = None

        # Track consecutive connection failures for repair issues
        self._consecutive_failures = 0

        super().__init__(
            hass,
            _LOGGER,
            name=f"{DOMAIN}_{self.device_id}",
            update_interval=DEFAULT_SCAN_INTERVAL,
            config_entry=entry,
        )

    @property
    def mqtt_connected(self) -> bool:
        """Return True if MQTT is connected."""
        return self._mqtt_client is not None and self._mqtt_client.is_connected

    @property
    def mqtt_credentials_expiration(self) -> datetime | None:
        """Return the MQTT credential expiration, if an MQTT client exists."""
        if self._mqtt_client is None:
            return None
        return self._mqtt_client.credentials_expiration

    async def _async_setup(self) -> None:
        """Continue the saved session, so a restart doesn't sign the mobile app out."""
        saved = await self._session_store.async_load()
        if saved and saved["phone"] == self._phone:
            self.client.restore_session(saved)

    async def _async_save_session(self, session: dict[str, Any]) -> None:
        """Save the session after a login or refresh."""
        await self._session_store.async_save({"phone": self._phone, **session})

    async def async_start_mqtt(self) -> bool:
        """Start MQTT connection for real-time updates."""
        # Get MAC address - either from config or from device data
        mac_address = self.device_mac
        if not mac_address and self.data:
            mac_address = self.data.mac_address

        if not mac_address:
            _LOGGER.warning("No MAC address available for MQTT connection")
            return False

        # Only attempt MQTT once the API client has authenticated. The token
        # itself is not needed for the (unauthenticated) Cognito identity used
        # by the MQTT client; this is purely a "are we logged in yet?" gate.
        if not self.client.access_token:
            _LOGGER.debug("Not authenticated yet, deferring MQTT connection")
            return False

        try:
            # Fetch AWS settings from API
            aws_settings = None
            api_settings = await self.client.async_get_settings()
            if api_settings:
                aws_settings = AwsIotSettings(
                    identity_pool_id=api_settings.identity_pool_id,
                    region=api_settings.region,
                )
                _LOGGER.debug(
                    "Using AWS settings from API: region=%s, identity_pool=%s",
                    aws_settings.region,
                    aws_settings.identity_pool_id,
                )
            else:
                _LOGGER.warning("Could not fetch AWS settings, using defaults")

            # Don't use HA's shared session - let MQTT client create its own
            # session with ThreadedResolver for reliable DNS resolution
            client = AquaTruMqttClient(
                device_mac=mac_address,
                aws_settings=aws_settings,
                on_message=self._on_mqtt_message,
                on_connection_change=self._on_mqtt_connection_change,
            )

            if await client.async_connect():
                self._mqtt_client = client
                _LOGGER.debug("MQTT connected")
                return True

            # Leave nothing behind: the next poll starts over with a new client
            _LOGGER.warning("Failed to connect to MQTT")
            await client.async_disconnect()
            return False

        except Exception as err:
            _LOGGER.error("Error starting MQTT: %s", err)
            return False

    @callback
    def _on_mqtt_connection_change(self) -> None:
        """Handle MQTT dropping or recovering."""
        self.async_update_listeners()
        if not self.mqtt_connected:
            # Poll now, which also returns to the shorter polling interval
            self.config_entry.async_create_task(self.hass, self.async_request_refresh())

    def _on_mqtt_message(self, topic: str, payload: dict[str, Any]) -> None:
        """Handle incoming MQTT message."""
        if self.data is None:
            _LOGGER.debug("Ignoring MQTT message - no data yet")
            return

        try:
            # Get device MAC from topic (format: aws/{mac}/event/...)
            topic_parts = topic.split("/")
            if len(topic_parts) < 4:
                return

            topic_mac = topic_parts[1]
            event_type = topic_parts[3]

            # Verify this is for our device
            expected_mac = self.device_mac or (self.data.mac_address if self.data else None)
            if expected_mac:
                clean_mac = expected_mac.replace(":", "").replace("-", "").lower()
                if topic_mac.lower() != clean_mac:
                    _LOGGER.debug("Ignoring MQTT message for different device: %s", topic_mac)
                    return

            _LOGGER.debug("Processing MQTT event: %s", event_type)

            # Parse and update data based on event type
            if event_type == "SENSOR-DATA":
                # A purifier that sends readings is online
                self._apply_updates({**parse_sensor_data(payload), "is_connected": True})
            elif event_type == "DEVICE-STATUS":
                self._apply_updates(parse_device_status(payload))
            elif event_type == "MCU-VERSION":
                self._apply_updates({**parse_mcu_version(payload), "is_connected": True})
            elif event_type == "WELCOME":
                _LOGGER.debug("Device welcomed on MQTT")

        except Exception as err:
            _LOGGER.error("Error processing MQTT message: %s", err)

    def _apply_updates(self, updates: dict[str, Any]) -> None:
        """Apply updates to the device data and notify listeners."""
        if not updates or self.data is None:
            return

        # Update data fields
        for key, value in updates.items():
            if hasattr(self.data, key):
                setattr(self.data, key, value)
                _LOGGER.debug("Updated %s = %s via MQTT", key, value)

        # Don't use async_set_updated_data: it restarts the polling timer, so a busy
        # purifier would hold off polling, the only source of usage data, forever.
        self.last_update_success = True
        self.async_update_listeners()

    async def _async_update_data(self) -> AquaTruDeviceData:
        """Fetch data from API."""
        self.update_interval = DEFAULT_SCAN_INTERVAL
        try:
            _LOGGER.debug("Fetching data for device_id: %s", self.device_id)
            data = await self.client.async_get_device_data(self.device_id)
            _LOGGER.debug("Got data: tds_tap=%s, tds_clean=%s, is_connected=%s",
                          data.tds_tap, data.tds_clean, data.is_connected)

            # Store MAC address if we got it from API
            if data.mac_address and not self.device_mac:
                self.device_mac = data.mac_address
                _LOGGER.debug("Got MAC address from API: %s", self.device_mac)

            # Once started, the MQTT client reconnects by itself
            if self._mqtt_client is None and self.device_mac:
                _LOGGER.debug("Attempting to start MQTT connection...")
                await self.async_start_mqtt()

            if self.mqtt_connected:
                self.update_interval = MQTT_FALLBACK_SCAN_INTERVAL

            # Success - reset failure counter and clear any connection issues
            if self._consecutive_failures > 0:
                self._consecutive_failures = 0
                async_delete_issue(
                    self.hass,
                    DOMAIN,
                    f"{ISSUE_CONNECTION_FAILED}_{self.config_entry.entry_id}",
                )

            return data
        except AquaTruAuthError as err:
            raise ConfigEntryAuthFailed(f"Authentication failed: {err}") from err
        except (AquaTruConnectionError, AquaTruApiError) as err:
            self._consecutive_failures += 1
            if self._consecutive_failures >= CONNECTION_FAILURE_THRESHOLD:
                async_create_issue(
                    self.hass,
                    DOMAIN,
                    f"{ISSUE_CONNECTION_FAILED}_{self.config_entry.entry_id}",
                    is_fixable=False,
                    severity=IssueSeverity.WARNING,
                    translation_key="connection_failed",
                    translation_placeholders={
                        "device_name": self.device_name,
                        "failures": str(self._consecutive_failures),
                    },
                )
            raise UpdateFailed(f"Connection error: {err}") from err
        except Exception as err:
            _LOGGER.exception("Unexpected error fetching data")
            raise UpdateFailed(f"Unexpected error: {err}") from err

    async def async_shutdown(self) -> None:
        """Shutdown the coordinator."""
        # Disconnect MQTT
        if self._mqtt_client:
            _LOGGER.debug("Disconnecting MQTT...")
            await self._mqtt_client.async_disconnect()
            self._mqtt_client = None

        await super().async_shutdown()
        # Close the API client session since we created it
        await self.client.close()
