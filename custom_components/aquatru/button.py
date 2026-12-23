"""Button platform for AquaTru integration.

Each button tells AquaTru that a filter has been replaced, like "I installed a new
filter" in the mobile app. That can't be undone, so the buttons are off by default.
"""
from __future__ import annotations

from dataclasses import dataclass

from homeassistant.components.button import ButtonEntity, ButtonEntityDescription
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import AquaTruConfigEntry
from .api import AquaTruApiError, AquaTruAuthError, AquaTruConnectionError
from .const import (
    ACTION_RESET_PRE,
    ACTION_RESET_RO,
    ACTION_RESET_VOC,
    ACTION_RESET_VOC_PH,
    BUTTON_RESET_PRE,
    BUTTON_RESET_RO,
    BUTTON_RESET_VOC,
    BUTTON_RESET_VOC_PH,
)
from .coordinator import AquaTruDataUpdateCoordinator
from .entity import AquaTruEntity

# One reset at a time
PARALLEL_UPDATES = 1


@dataclass(frozen=True, kw_only=True)
class AquaTruButtonEntityDescription(ButtonEntityDescription):
    """Describes an AquaTru filter reset button."""

    action: str


BUTTON_DESCRIPTIONS: tuple[AquaTruButtonEntityDescription, ...] = tuple(
    AquaTruButtonEntityDescription(
        key=key,
        translation_key=key,
        icon="mdi:filter-check",
        entity_category=EntityCategory.CONFIG,
        entity_registry_enabled_default=False,
        action=action,
    )
    for key, action in (
        (BUTTON_RESET_PRE, ACTION_RESET_PRE),
        (BUTTON_RESET_RO, ACTION_RESET_RO),
        (BUTTON_RESET_VOC, ACTION_RESET_VOC),
        (BUTTON_RESET_VOC_PH, ACTION_RESET_VOC_PH),
    )
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: AquaTruConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up AquaTru buttons based on a config entry."""
    coordinator = entry.runtime_data.coordinator

    async_add_entities(
        AquaTruResetFilterButton(coordinator, description)
        for description in BUTTON_DESCRIPTIONS
    )


class AquaTruResetFilterButton(AquaTruEntity, ButtonEntity):
    """Button that resets the life of one filter."""

    entity_description: AquaTruButtonEntityDescription

    def __init__(
        self,
        coordinator: AquaTruDataUpdateCoordinator,
        description: AquaTruButtonEntityDescription,
    ) -> None:
        """Initialize the button."""
        super().__init__(coordinator, description.key)
        self.entity_description = description

    async def async_press(self) -> None:
        """Reset the filter."""
        try:
            await self.coordinator.client.async_reset_filter(
                self.coordinator.device_id, self.entity_description.action
            )
        except (AquaTruApiError, AquaTruAuthError, AquaTruConnectionError) as err:
            raise HomeAssistantError(f"The filter was not reset: {err}") from err
