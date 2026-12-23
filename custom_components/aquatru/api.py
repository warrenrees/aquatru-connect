"""API client for AquaTru water purifiers.

Architecture Overview
--------------------
This module provides the HTTP API client for communicating with the AquaTru cloud
service. It handles authentication, token refresh, and data retrieval.

Data Flow:
    1. Login: Phone/password authentication returns an access and a refresh token
    2. Refresh: The refresh token renews the access token without a new login
    3. Polling: Calls to /user/purifiers list the devices and their readings
    4. Statistics: Separate endpoint for daily/weekly/monthly/yearly usage

AquaTru allows one session per account: a new login, from any device, cancels the
previous one, while a refresh does not. So a login here signs the user out of the
mobile app, and this client logs in only when there is no session left to refresh.

The client can work standalone or with a provided aiohttp session. When no
session is provided, it creates one with ThreadedResolver for reliable DNS
resolution on embedded devices.

See Also:
    - coordinator.py: Uses this client for Home Assistant data updates
    - mqtt.py: Real-time updates that supplement API polling
"""
from __future__ import annotations

import asyncio
import logging
import math
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import aiohttp
from homeassistant.util import dt as dt_util

from .const import (
    API_BASE_URL,
    API_TIMEOUT_SECONDS,
    DEFAULT_COUNTRY_CODE,
    ENDPOINT_LOGIN,
    ENDPOINT_PURIFIERS,
    ENDPOINT_REFRESH_TOKEN,
    ENDPOINT_SETTINGS,
    TOKEN_LIFETIME,
)
from .session import create_session

_LOGGER = logging.getLogger(__name__)


class AquaTruAuthError(Exception):
    """Authentication error."""


class AquaTruConnectionError(Exception):
    """Connection error."""


class AquaTruApiError(Exception):
    """General API error."""

    def __init__(self, message: str, status: int | None = None) -> None:
        """Keep the HTTP status, if there was one."""
        super().__init__(message)
        self.status = status

    @property
    def is_refusal(self) -> bool:
        """Return True if the service refused the request, rather than being unavailable."""
        return self.status is not None and self.status < 500 and self.status not in (408, 429)


@dataclass
class AquaTruDevice:
    """Representation of an AquaTru device."""

    device_id: str
    name: str
    model: str
    serial_number: str | None = None
    mac_address: str | None = None
    location: str | None = None
    location_id: str | None = None
    is_connected: bool = False


@dataclass
class AquaTruAwsSettings:
    """AWS IoT settings from the API."""

    identity_pool_id: str
    user_pool_id: str
    client_id: str
    region: str
    policy_name: str


@dataclass
class AquaTruDeviceData:
    """Data from an AquaTru device."""

    device_id: str
    mac_address: str | None = None
    # TDS readings
    tds_tap: int | None = None
    tds_clean: int | None = None
    # Filter life percentages
    filter_pre_life: int | None = None
    filter_ro_life: int | None = None
    filter_voc_life: int | None = None
    # Connection status
    is_connected: bool = False
    connection_name: str | None = None  # WiFi network name
    # Usage statistics
    daily_usage: float | None = None
    weekly_usage: float | None = None
    monthly_usage: float | None = None
    yearly_usage: float | None = None
    total_usage: float | None = None  # purifiedAmount in gallons
    filtration_time: int | None = None  # In seconds, resets to zero
    # Savings statistics
    money_saved: float | None = None
    bottles_saved: int | None = None
    water_cost: float | None = None  # Cost per bottle
    bottle_size: float | None = None  # Bottle size in gallons
    # Device status flags
    is_filtering: bool = False
    is_clean_tank_full: bool = False
    is_tap_removed: bool = False
    is_tap_near_end: bool = False
    is_clean_removed: bool = False
    is_purifier_synced: bool = False
    is_cover_up: bool = False
    # Device info
    wifi_version: str | None = None
    mcu_version: str | None = None
    purchase_date: datetime | None = None
    is_voc_ph: bool | None = None  # Has VOC pH+ filter
    # Last update timestamp
    last_updated: datetime | None = None


class AquaTruApiClient:
    """API client for AquaTru."""

    def __init__(
        self,
        phone: str,
        password: str,
        country_code: str = DEFAULT_COUNTRY_CODE,
        session: aiohttp.ClientSession | None = None,
        on_session_update: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
    ) -> None:
        """Initialize the API client.

        on_session_update is awaited with the new session after every login and
        refresh, in the form that restore_session accepts.
        """
        # Store phone number - will add +1 prefix if needed during login
        self._phone = phone
        self._password = password
        self._country_code = country_code
        self._session = session
        self._access_token: str | None = None
        self._refresh_token: str | None = None
        self._token_expiry: datetime | None = None
        self._on_session_update = on_session_update
        self._refresh_lock = asyncio.Lock()
        self._aws_settings: AquaTruAwsSettings | None = None
        self._close_session = False

    @property
    def aws_settings(self) -> AquaTruAwsSettings | None:
        """Return the AWS settings."""
        return self._aws_settings

    @property
    def access_token(self) -> str | None:
        """Return the access token."""
        return self._access_token

    async def _ensure_session(self) -> aiohttp.ClientSession:
        """Ensure we have an active session."""
        if self._session is None or self._session.closed:
            self._session = create_session()
            self._close_session = True
        return self._session

    async def close(self) -> None:
        """Close the session if we created it."""
        if self._close_session and self._session and not self._session.closed:
            await self._session.close()

    def restore_session(self, session: dict[str, Any]) -> None:
        """Continue a session saved by on_session_update instead of logging in."""
        self._access_token = session["access_token"]
        self._refresh_token = session["refresh_token"]
        self._token_expiry = datetime.fromisoformat(session["expires_at"])

    async def _set_session(self, access_token: str, refresh_token: str | None) -> None:
        """Start using new tokens."""
        self._access_token = access_token
        self._refresh_token = refresh_token
        self._token_expiry = datetime.now(UTC) + TOKEN_LIFETIME
        if self._on_session_update:
            await self._on_session_update(
                {
                    "access_token": access_token,
                    "refresh_token": refresh_token,
                    "expires_at": self._token_expiry.isoformat(),
                }
            )

    def _get_headers(self, include_auth: bool = True) -> dict[str, str]:
        """Get request headers.

        The service expects the bare token. With a "Bearer " prefix it answers 401.
        """
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "Dart/3.6 (dart:io)",
        }
        if include_auth and self._access_token:
            headers["Authorization"] = self._access_token
        return headers

    async def _request(
        self,
        method: str,
        endpoint: str,
        data: dict[str, Any] | None = None,
        include_auth: bool = True,
        retry_auth: bool = True,
    ) -> Any:
        """Make an API request."""
        session = await self._ensure_session()
        url = f"{API_BASE_URL}/{endpoint}"
        headers = self._get_headers(include_auth)
        token = self._access_token

        try:
            async with session.request(
                method, url, json=data, headers=headers, timeout=aiohttp.ClientTimeout(total=API_TIMEOUT_SECONDS)
            ) as response:
                if response.status == 204:
                    return {}

                try:
                    response_data = await response.json()
                except Exception as json_err:
                    _LOGGER.error("Failed to parse JSON response from %s: %s", endpoint, json_err)
                    if response.status < 400:
                        raise AquaTruApiError("Unreadable response") from json_err
                    response_data = {}

                if response.status == 401 and retry_auth and include_auth:
                    # Token expired, try to refresh
                    _LOGGER.debug("Token expired, attempting refresh")
                    refreshed = await self._refresh_auth_token(token)
                    try:
                        return await self._request(
                            method, endpoint, data, include_auth, retry_auth=False
                        )
                    except AquaTruAuthError:
                        if not refreshed:
                            raise
                    # The refreshed token is refused too: another device has signed in
                    await self.async_login()
                    return await self._request(
                        method, endpoint, data, include_auth, retry_auth=False
                    )

                if response.status == 401:
                    raise AquaTruAuthError("Authentication failed")

                if response.status >= 400:
                    error_msg = response_data.get("message", "Unknown error") if isinstance(response_data, dict) else str(response_data)
                    _LOGGER.error(
                        "API error %s: %s - %s", response.status, endpoint, error_msg
                    )
                    raise AquaTruApiError(f"API error: {error_msg}", response.status)

                return response_data

        except aiohttp.ClientError as err:
            _LOGGER.error("Connection error: %s", err)
            raise AquaTruConnectionError(f"Connection failed: {err}") from err
        except TimeoutError as err:
            _LOGGER.error("Request timeout for %s", endpoint)
            raise AquaTruConnectionError("Request timed out") from err

    @staticmethod
    def _app_info() -> dict[str, Any]:
        """Return the fields the mobile app sends with a login or refresh."""
        return {
            "devicePushToken": {"key": "fcm", "value": ""},
            "deviceToken": "",
            "appVersion": "2.0.57",
            "osVersion": "14",
            "mobilePlatform": "Android",
        }

    async def async_login(self) -> bool:
        """Log in with the phone number and password.

        This signs the account out everywhere else, including the mobile app.
        """
        # Ensure phone has + prefix
        phone = self._phone if self._phone.startswith("+") else f"+1{self._phone}"
        _LOGGER.debug("Logging in (country: %s)", self._country_code)

        payload = {
            "phoneNumber": {
                "phone": phone,
                "countryCode": self._country_code,
            },
            "password": self._password,
            "firmwareToken": "",
            **self._app_info(),
        }

        try:
            response = await self._request(
                "POST",
                ENDPOINT_LOGIN,
                data=payload,
                include_auth=False,
            )
        except AquaTruApiError as err:
            if err.is_refusal:
                raise AquaTruAuthError(f"Login failed: {err}") from err
            raise

        # A refused login can also arrive as HTTP 200 with status false. Never log
        # the response: it holds the account's personal details.
        data = (response.get("data") or {}) if response.get("status") else {}
        access_token = data.get("accessToken")
        if not access_token:
            raise AquaTruAuthError("Login failed: no access token received")

        await self._set_session(access_token, data.get("refreshToken"))
        _LOGGER.debug("Login successful")
        return True

    async def _refresh_auth_token(self, stale_token: str | None = None) -> bool:
        """Renew the access token, logging in only if the session is gone.

        stale_token is the token that was just refused. If another request has
        replaced it in the meantime, there is nothing left to do.

        Returns True if the session was refreshed, False if it took a login.
        """
        async with self._refresh_lock:
            if stale_token is not None and self._access_token != stale_token:
                return True

            if not self._refresh_token:
                _LOGGER.debug("No refresh token, logging in")
                await self.async_login()
                return False

            try:
                response = await self._request(
                    "POST",
                    ENDPOINT_REFRESH_TOKEN,
                    data={"refreshToken": self._refresh_token, **self._app_info()},
                    include_auth=False,
                    retry_auth=False,
                )
            except AquaTruAuthError:
                response = {}
            except AquaTruApiError as err:
                # An outage says nothing about the session, so don't log in over it
                if not err.is_refusal:
                    raise
                response = {}

            # A dead refresh token is reported as HTTP 200 with status false
            data = (response.get("data") or {}) if response.get("status") else {}
            access_token = data.get("accessToken")
            if not access_token:
                _LOGGER.debug("Session can no longer be refreshed, logging in")
                await self.async_login()
                return False

            # The service normally sends no new refresh token: the old one stays valid
            await self._set_session(
                access_token, data.get("refreshToken") or self._refresh_token
            )
            _LOGGER.debug("Token refreshed")
            return True

    async def async_get_settings(self) -> AquaTruAwsSettings | None:
        """Fetch AWS settings from the API.

        This endpoint returns the current AWS IoT configuration including
        Cognito identity pool, user pool, and other settings that may change.
        """
        session = await self._ensure_session()
        url = f"{API_BASE_URL}/{ENDPOINT_SETTINGS}"
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "Dart/3.6 (dart:io)",
        }

        try:
            async with session.get(
                url, headers=headers, timeout=aiohttp.ClientTimeout(total=API_TIMEOUT_SECONDS)
            ) as response:
                if response.status != 200:
                    _LOGGER.warning("Failed to get settings: %s", response.status)
                    return None

                data = await response.json()

                if not data.get("status"):
                    _LOGGER.warning("Settings response status is false")
                    return None

                settings_data = data.get("data", {})
                aws_details = settings_data.get("awsDetails", {})

                if not aws_details:
                    _LOGGER.warning("No AWS details in settings response")
                    return None

                self._aws_settings = AquaTruAwsSettings(
                    identity_pool_id=aws_details.get("identityPoolId", ""),
                    user_pool_id=aws_details.get("awsUserPoolId", ""),
                    client_id=aws_details.get("awsClientId", ""),
                    region=aws_details.get("region", "us-east-1"),
                    policy_name=aws_details.get("awsPolicyName", ""),
                )

                _LOGGER.debug(
                    "Got AWS settings: region=%s, identity_pool=%s",
                    self._aws_settings.region,
                    self._aws_settings.identity_pool_id,
                )
                return self._aws_settings

        except Exception as err:
            _LOGGER.warning("Error fetching settings: %s", err)
            return None

    async def async_ensure_authenticated(self) -> None:
        """Ensure we have a valid authentication token."""
        if not self._access_token:
            await self.async_login()

        # Refresh if token expires in less than 5 minutes
        elif self._token_expiry and datetime.now(UTC) >= self._token_expiry - timedelta(minutes=5):
            await self._refresh_auth_token()

    async def async_get_devices(self) -> list[AquaTruDevice]:
        """Get list of devices for the user."""
        await self.async_ensure_authenticated()

        response = await self._request("GET", ENDPOINT_PURIFIERS)
        purifiers = response if isinstance(response, list) else response.get("purifiers", [])
        devices = [device for data in purifiers if (device := self._parse_device(data))]

        _LOGGER.debug("Found %d devices", len(devices))
        return devices

    def _parse_device(self, data: dict[str, Any]) -> AquaTruDevice | None:
        """Parse device data from API response."""
        device_id = data.get("id") or data.get("deviceId") or data.get("purifierId")
        if not device_id:
            return None

        # Handle connectionStatus field from API
        is_connected = data.get("connectionStatus") == "connected" or data.get("isConnected", False)

        return AquaTruDevice(
            device_id=str(device_id),
            name=data.get("name") or data.get("deviceName") or f"AquaTru {device_id[:8]}",
            model=data.get("modelNumber") or data.get("model") or "AquaTru Classic Smart",
            serial_number=data.get("serialNumber") or data.get("serial"),
            mac_address=data.get("macAddress"),
            location=data.get("location") or data.get("locationName") or data.get("connectionName"),
            location_id=data.get("locationId"),
            is_connected=is_connected,
        )

    async def async_get_statistics(
        self, device_id: str, time_period: str, amount: int = 7
    ) -> list[dict[str, Any]]:
        """Get usage statistics for a device.

        Args:
            device_id: The device ID
            time_period: One of 'day', 'week', 'month', 'year'
            amount: Number of periods to retrieve

        Returns:
            List of dicts with 'amount' and 'period' keys
        """
        endpoint = f"{ENDPOINT_PURIFIERS}/{device_id}/statistic?amount={amount}&timePeriod={time_period}"
        response = await self._request("GET", endpoint)
        return response if isinstance(response, list) else []

    async def async_get_device_data(self, device_id: str) -> AquaTruDeviceData:
        """Get current data for a device."""
        await self.async_ensure_authenticated()

        device_data = AquaTruDeviceData(device_id=device_id)

        purifiers = await self._request("GET", ENDPOINT_PURIFIERS)
        purifier = next(
            (p for p in purifiers if isinstance(p, dict) and p.get("id") == device_id), None
        )
        if purifier is None:
            raise AquaTruApiError("The purifier was not found on this account")
        self._parse_dashboard_purifier(purifier, device_data)

        # Usage is extra: if only the statistics fail, keep the other readings
        try:
            await self._fetch_usage_statistics(device_id, device_data)
        except AquaTruApiError as err:
            _LOGGER.warning("Failed to fetch usage statistics: %s", err)

        device_data.last_updated = datetime.now(UTC)
        return device_data

    async def async_reset_filter(self, device_id: str, action: str) -> None:
        """Tell AquaTru that a filter has been replaced.

        action is one of the ACTION_RESET_* constants. The service only confirms
        the request: the new filter life can take up to 3 hours to show.
        """
        await self.async_ensure_authenticated()
        await self._request(
            "POST", f"{ENDPOINT_PURIFIERS}/{device_id}/actions", data={"action": action}
        )

    async def _fetch_usage_statistics(
        self, device_id: str, device_data: AquaTruDeviceData
    ) -> None:
        """Fetch and parse usage statistics for daily, weekly, monthly and yearly usage."""
        today = dt_util.now()

        # Get daily stats. Days without usage are left out, so no entry means zero.
        daily_stats = await self.async_get_statistics(device_id, "day", 7)
        device_data.daily_usage = self._exact_period_usage(
            daily_stats, today.strftime("%Y-%m-%d")
        )

        # Get weekly stats (last 4 weeks, find this week's usage)
        weekly_stats = await self.async_get_statistics(device_id, "week", 4)
        device_data.weekly_usage = self._select_period_usage(
            weekly_stats, today.strftime("%G-%V")
        )

        # Get monthly stats (last 3 months, find this month's usage)
        monthly_stats = await self.async_get_statistics(device_id, "month", 3)
        device_data.monthly_usage = self._select_period_usage(
            monthly_stats, today.strftime("%Y-%m")
        )

        # Get yearly stats, in the same form as the mobile app asks for them
        yearly_stats = await self.async_get_statistics(device_id, "year", 5)
        device_data.yearly_usage = self._exact_period_usage(yearly_stats, today.strftime("%Y"))

        _LOGGER.debug("Usage stats: daily=%s, weekly=%s, monthly=%s, yearly=%s",
                      device_data.daily_usage, device_data.weekly_usage,
                      device_data.monthly_usage, device_data.yearly_usage)

    @staticmethod
    def _exact_period_usage(stats: list[dict[str, Any]], period: str) -> float | None:
        """Return the usage for exactly this period, or zero if it has no entry."""
        for entry in stats:
            if entry.get("period") == period:
                return AquaTruApiClient._safe_float(entry.get("amount"))
        return 0.0

    @staticmethod
    def _select_period_usage(
        stats: list[dict[str, Any]], current_period: str
    ) -> float | None:
        """Return the usage amount for the current period from a stats list.

        The ``/statistic`` endpoint returns a list of ``{"period", "amount"}``
        entries. We prefer an exact match on ``current_period``, but the API may
        omit the current period entirely (e.g. no usage logged yet this week) or
        format it differently than our computed string (this is why the weekly
        ISO-week format in particular often failed to match). In those cases we
        fall back to the most recent period present so the sensor reports a real
        value instead of "unknown".
        """
        by_period: dict[str, Any] = {
            str(s.get("period")): s.get("amount")
            for s in stats
            if isinstance(s, dict) and s.get("period") is not None
        }
        if not by_period:
            return None

        _LOGGER.debug(
            "Stats periods available: %s (looking for %s)",
            sorted(by_period), current_period,
        )

        if current_period in by_period:
            return AquaTruApiClient._safe_float(by_period[current_period])

        # Periods are ISO-style strings, so the lexicographic max is the latest.
        latest_period = max(by_period)
        return AquaTruApiClient._safe_float(by_period[latest_period])

    def _parse_dashboard_purifier(
        self, data: dict[str, Any], device_data: AquaTruDeviceData
    ) -> None:
        """Parse purifier data from dashboard response."""
        _LOGGER.debug("Parsing purifier data: tdsTap=%s, tdsClean=%s, connectionStatus=%s",
                      data.get("tdsTap"), data.get("tdsClean"), data.get("connectionStatus"))

        # MAC address
        device_data.mac_address = data.get("macAddress")

        # TDS readings
        device_data.tds_tap = self._safe_int(data.get("tdsTap"))
        device_data.tds_clean = self._safe_int(data.get("tdsClean"))

        # Filter life percentages from nested objects
        pre_filter = data.get("preFilter", {})
        ro_filter = data.get("revFilter", {})
        voc_filter = data.get("vocFilter", {})

        device_data.filter_pre_life = self._safe_int(pre_filter.get("health"))
        device_data.filter_ro_life = self._safe_int(ro_filter.get("health"))
        device_data.filter_voc_life = self._safe_int(voc_filter.get("health"))

        # Connection status
        device_data.is_connected = data.get("connectionStatus") == "connected"
        device_data.connection_name = data.get("connectionName")

        # Usage data
        device_data.total_usage = self._safe_float(data.get("purifiedAmount"))
        device_data.filtration_time = self._safe_int(data.get("filtrationTime"))

        # Money/bottle statistics.
        #
        # The cloud returns moneyStatistic.dollarsSaved as null and its
        # bottleSaved field uses a different bottle size than the app displays,
        # so we replicate the app's own calculation from the raw inputs:
        #   bottles saved = ceil(purifiedAmount / bottleSize)
        #   money saved   = (purifiedAmount / bottleSize / quantityInPack)
        #                     * waterCost            (waterCost = price per pack)
        money_stats = data.get("moneyStatistic", {})
        water_cost = self._safe_float(money_stats.get("waterCost"))
        bottle_size = self._safe_float(money_stats.get("bottleSize"))
        quantity_in_pack = self._safe_int(money_stats.get("quantityInPack"))
        purified = self._safe_float(data.get("purifiedAmount"))

        device_data.water_cost = water_cost
        device_data.bottle_size = bottle_size

        if purified is not None and bottle_size:
            bottles_needed = purified / bottle_size
            device_data.bottles_saved = math.ceil(bottles_needed)
            if water_cost is not None and quantity_in_pack:
                device_data.money_saved = round(
                    bottles_needed / quantity_in_pack * water_cost, 2
                )
        else:
            # Fall back to the cloud-provided values if we can't compute.
            device_data.bottles_saved = self._safe_int(money_stats.get("bottleSaved"))
            device_data.money_saved = self._safe_float(money_stats.get("dollarsSaved"))

        # Device status flags
        device_data.is_filtering = data.get("isFiltering", False)
        device_data.is_clean_tank_full = data.get("isCleanTankFull", False)
        device_data.is_tap_removed = data.get("isTapRemoved", False)
        device_data.is_tap_near_end = data.get("isTapNearEnd", False)
        device_data.is_clean_removed = data.get("isCleanRemoved", False)
        device_data.is_purifier_synced = data.get("isPurifierSynced", False)
        device_data.is_cover_up = data.get("isCoverUp", False)

        # Device info
        device_data.wifi_version = data.get("wifiVersion")
        device_data.mcu_version = data.get("mcuVersion")
        device_data.is_voc_ph = data.get("isVocPH")

        # Parse purchase date
        purchase_date_str = data.get("purchaseDate")
        if purchase_date_str:
            try:
                device_data.purchase_date = datetime.fromisoformat(
                    purchase_date_str.replace("Z", "+00:00")
                )
            except ValueError:
                pass

    @staticmethod
    def _safe_int(value: Any) -> int | None:
        """Safely convert a value to int."""
        if value is None:
            return None
        try:
            return int(float(value))
        except (ValueError, TypeError):
            return None

    @staticmethod
    def _safe_float(value: Any) -> float | None:
        """Safely convert a value to float."""
        if value is None:
            return None
        try:
            return float(value)
        except (ValueError, TypeError):
            return None
