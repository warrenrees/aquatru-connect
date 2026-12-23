"""Test sign-in, token refresh and keeping the session across restarts.

AquaTru allows one session per account, so every avoidable sign-in logs the phone app out.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

import aiohttp
import pytest
from homeassistant.config_entries import ConfigEntryState

from custom_components.aquatru.api import (
    AquaTruApiClient,
    AquaTruApiError,
    AquaTruAuthError,
    AquaTruConnectionError,
)

from .conftest import FakeApi

LOGIN = "POST v2/auth/login"
REFRESH = "POST v2/auth/refreshToken"


def signed_in(client: AquaTruApiClient, expires_in: timedelta = timedelta(hours=20)) -> None:
    """Give the client an existing session."""
    client.restore_session({
        "access_token": "old-token",
        "refresh_token": "old-refresh",
        "expires_at": (datetime.now(UTC) + expires_in).isoformat(),
    })


async def test_login_uses_the_app_endpoint(client, fake_api):
    """Sign-in goes to v2 and reads the tokens from 'data'."""
    await client.async_login()

    assert fake_api.paths() == [LOGIN]
    assert client.access_token == "login-token"
    body = fake_api.calls[0]["json"]
    assert body["phoneNumber"] == {"phone": "+15551234567", "countryCode": "US"}


@pytest.mark.parametrize("reply", [
    (200, {"status": False, "message": "Incorrect password"}),
    (401, {"message": "unauthorized"}),
    (400, {"message": "bad"}),
])
async def test_rejected_login_is_an_auth_error(client, fake_api, reply):
    """A refused sign-in asks the user to sign in again."""
    fake_api.on("POST", "v2/auth/login", reply)
    with pytest.raises(AquaTruAuthError):
        await client.async_login()


async def test_server_error_on_login_is_not_an_auth_error(client, fake_api):
    """A server fault must not ask the user for a new password."""
    fake_api.on("POST", "v2/auth/login", (503, {"message": "down"}))
    with pytest.raises(AquaTruApiError):
        await client.async_login()


async def test_login_response_is_never_logged(client, fake_api, caplog):
    """The v2 reply holds personal details, so a bad one must not reach the log."""
    fake_api.on("POST", "v2/auth/login", (200, {"status": True, "data": {"email": "me@example.com"}}))
    with pytest.raises(AquaTruAuthError):
        await client.async_login()
    assert "me@example.com" not in caplog.text


async def test_expired_token_is_refreshed_without_signing_in(client, fake_api):
    """A 401 triggers one refresh, then the request is retried with the new token."""
    signed_in(client)
    fake_api.on("GET", "v1/user/purifiers", (401, {}), (200, []))

    await client._request("GET", "v1/user/purifiers")

    assert fake_api.paths() == ["GET v1/user/purifiers", REFRESH, "GET v1/user/purifiers"]
    assert fake_api.calls[1]["json"]["refreshToken"] == "old-refresh"
    assert fake_api.calls[2]["headers"]["Authorization"] == "refreshed-token"


async def test_refresh_keeps_the_refresh_token(client, fake_api):
    """The service sends no new refresh token, so the old one stays in use."""
    signed_in(client, expires_in=timedelta(minutes=1))

    await client.async_ensure_authenticated()
    assert client._refresh_token == "old-refresh"


async def test_refused_refresh_falls_back_to_login(client, fake_api):
    """The service reports a dead refresh token as HTTP 200 with status false."""
    signed_in(client, expires_in=timedelta(minutes=1))
    fake_api.on("POST", "v2/auth/refreshToken", (200, {"status": False}))

    await client.async_ensure_authenticated()

    assert fake_api.paths() == [REFRESH, LOGIN]
    assert client.access_token == "login-token"


@pytest.mark.parametrize(("reply", "error"), [
    ((503, {"message": "down"}), AquaTruApiError),
    ((0, aiohttp.ClientError("offline")), AquaTruConnectionError),
])
async def test_outage_during_refresh_does_not_sign_in(client, fake_api, reply, error):
    """An outage is not a dead session, so it must not cost the phone its session."""
    signed_in(client, expires_in=timedelta(minutes=1))
    fake_api.on("POST", "v2/auth/refreshToken", reply)

    with pytest.raises(error):
        await client.async_ensure_authenticated()
    assert LOGIN not in fake_api.paths()


async def test_restored_session_needs_no_sign_in(client, fake_api):
    """After a restart the saved session is used as it is."""
    signed_in(client)
    await client.async_get_device_data("dev")
    assert LOGIN not in fake_api.paths()
    assert REFRESH not in fake_api.paths()


async def test_devices_are_listed_with_the_raw_token(client, fake_api):
    """v2 sign-in has no device list, and the service refuses a Bearer prefix."""
    await client.async_login()
    devices = await client.async_get_devices()

    assert [(d.device_id, d.model) for d in devices] == [("dev", "AD2020")]
    assert fake_api.calls[-1]["headers"]["Authorization"] == "login-token"


async def test_session_survives_a_restart(hass, hass_storage, config_entry, fake_api, monkeypatch,
                                          mock_mqtt_client):
    """The session is saved on sign-in and used again when the entry reloads."""
    fake_api.on("GET", "v1/user/purifiers", (200, [{"id": "test-device-id-123"}]))
    fake_api.on("GET", "v1/user/purifiers/test-device-id-123/statistic", (200, []))
    use_fake_api(monkeypatch, fake_api)

    assert await hass.config_entries.async_setup(config_entry.entry_id)
    await hass.async_block_till_done()
    assert await hass.config_entries.async_reload(config_entry.entry_id)
    await hass.async_block_till_done()

    assert config_entry.state is ConfigEntryState.LOADED
    assert fake_api.paths().count(LOGIN) == 1


async def test_session_of_another_account_is_not_used(hass, hass_storage, config_entry, fake_api,
                                                      monkeypatch, mock_mqtt_client):
    """Reconfiguring to a different phone number must not reuse the old session."""
    fake_api.on("GET", "v1/user/purifiers", (200, [{"id": "test-device-id-123"}]))
    fake_api.on("GET", "v1/user/purifiers/test-device-id-123/statistic", (200, []))
    use_fake_api(monkeypatch, fake_api)

    assert await hass.config_entries.async_setup(config_entry.entry_id)
    hass.config_entries.async_update_entry(config_entry, data={**config_entry.data, "phone": "5559999999"})
    assert await hass.config_entries.async_reload(config_entry.entry_id)
    await hass.async_block_till_done()

    assert fake_api.paths().count(LOGIN) == 2


async def test_saved_session_is_deleted_with_the_entry(hass, hass_storage, config_entry, fake_api,
                                                       monkeypatch, mock_mqtt_client):
    """Removing the integration removes the saved tokens."""
    fake_api.on("GET", "v1/user/purifiers", (200, [{"id": "test-device-id-123"}]))
    fake_api.on("GET", "v1/user/purifiers/test-device-id-123/statistic", (200, []))
    use_fake_api(monkeypatch, fake_api)
    key = f"aquatru.{config_entry.entry_id}"

    assert await hass.config_entries.async_setup(config_entry.entry_id)
    await hass.async_block_till_done()
    assert hass_storage[key]["data"]["access_token"] == "login-token"

    await hass.config_entries.async_remove(config_entry.entry_id)
    await hass.async_block_till_done()
    assert key not in hass_storage


def use_fake_api(monkeypatch, fake_api) -> None:
    """Make every client session talk to the fake service."""
    from unittest.mock import AsyncMock, MagicMock

    def make():
        session = MagicMock()
        session.closed = False
        session.close = AsyncMock()
        session.request = fake_api.request
        session.get = MagicMock(side_effect=aiohttp.ClientError("settings not faked"))
        return session

    monkeypatch.setattr("custom_components.aquatru.api.create_session", make)


async def test_refused_refreshed_token_leads_to_a_login(client, fake_api):
    """A refresh may succeed after another device signed in, yet give a token that is refused."""
    signed_in(client)
    fake_api.on("GET", "v1/user/purifiers", (401, {}), (401, {}), (200, []))

    assert await client._request("GET", "v1/user/purifiers") == []
    assert [p for p in fake_api.paths() if p.startswith("POST")] == [REFRESH, LOGIN]


async def test_only_one_login_when_access_is_really_gone(client, fake_api):
    """When a fresh login is refused as well, stop there."""
    signed_in(client)
    fake_api.on("GET", "v1/user/purifiers", (401, {}))
    fake_api.on("POST", "v2/auth/refreshToken", (200, {"status": False}))

    with pytest.raises(AquaTruAuthError):
        await client._request("GET", "v1/user/purifiers")
    assert fake_api.paths().count(LOGIN) == 1


async def test_unreadable_reply_is_not_an_auth_error(client, fake_api):
    """A maintenance page instead of JSON must not ask the user for a new password."""
    fake_api.on("POST", "v2/auth/login", (200, FakeApi.NOT_JSON))
    with pytest.raises(AquaTruApiError):
        await client.async_login()
