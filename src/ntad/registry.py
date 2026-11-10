"""Plugin registries and the interfaces plugins implement.

Algorithms are added by registering a class here, never by copying pipeline code.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Protocol, runtime_checkable

import numpy as np
from numpy.typing import NDArray

FeatureMatrix = NDArray[np.float64]
"""Rows are flows, columns are features, in the order given by the feature names."""

Scores = NDArray[np.float64]
"""One value per flow. Higher means more anomalous."""


class RegistryError(LookupError):
    """A plugin name is unknown or already taken."""


class Registry[T]:
    """Maps a stable name to one plugin. Names are unique and never silently replaced."""

    def __init__(self, kind: str) -> None:
        """Create an empty registry; ``kind`` names the plugin type in error messages."""
        self._kind = kind
        self._items: dict[str, T] = {}

    def register(self, name: str) -> Callable[[T], T]:
        """Return a decorator that registers a plugin under ``name``.

        Raises:
            RegistryError: If the name is malformed or already registered.
        """
        if not name or name != name.lower() or not name.replace("_", "").isalnum():
            raise RegistryError(
                f"{self._kind} name must be lowercase letters, digits and underscores: {name!r}"
            )

        def decorator(item: T) -> T:
            if name in self._items:
                raise RegistryError(
                    f"{self._kind} {name!r} is already registered. "
                    "Extend the existing plugin instead of adding a second one."
                )
            self._items[name] = item
            return item

        return decorator

    def get(self, name: str) -> T:
        """Return the plugin registered under ``name``.

        Raises:
            RegistryError: If nothing is registered under that name.
        """
        try:
            return self._items[name]
        except KeyError:
            available = ", ".join(self.names()) or "none"
            raise RegistryError(f"unknown {self._kind} {name!r}. Available: {available}") from None

    def names(self) -> tuple[str, ...]:
        """Return all registered names in sorted order."""
        return tuple(sorted(self._items))


@runtime_checkable
class Detector(Protocol):
    """An anomaly detector. Construct it from config; all randomness comes from ``seed``."""

    def fit(self, features: FeatureMatrix, feature_names: Sequence[str]) -> None:
        """Learn what normal looks like from training flows only."""
        ...

    def score(self, features: FeatureMatrix) -> Scores:
        """Return one score per row, higher meaning more anomalous. Must not refit."""
        ...


DetectorFactory = Callable[..., Detector]
"""Builds a detector from keyword hyperparameters, including ``seed``."""

DETECTORS: Registry[DetectorFactory] = Registry("detector")
"""Every detector the pipeline can run. Populated by modules in ``ntad.detectors``."""
