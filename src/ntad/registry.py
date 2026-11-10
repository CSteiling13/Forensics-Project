"""Detector registry and the interface detectors implement."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Protocol, runtime_checkable

import numpy as np
from numpy.typing import NDArray

# Rows are flows, columns are features.
FeatureMatrix = NDArray[np.float64]
# One value per flow, higher is more anomalous.
Scores = NDArray[np.float64]


class RegistryError(LookupError):
    pass


class Registry[T]:
    def __init__(self, kind: str) -> None:
        self._kind = kind
        self._items: dict[str, T] = {}

    def register(self, name: str) -> Callable[[T], T]:
        """Decorator that registers a plugin. Duplicate names are an error, not an override."""
        if not name or name != name.lower() or not name.replace("_", "").isalnum():
            raise RegistryError(
                f"{self._kind} name must be lowercase letters, digits and underscores: {name!r}"
            )

        def decorator(item: T) -> T:
            if name in self._items:
                raise RegistryError(f"{self._kind} {name!r} is already registered")
            self._items[name] = item
            return item

        return decorator

    def get(self, name: str) -> T:
        try:
            return self._items[name]
        except KeyError:
            available = ", ".join(self.names()) or "none"
            raise RegistryError(f"unknown {self._kind} {name!r}. Available: {available}") from None

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._items))


@runtime_checkable
class Detector(Protocol):
    def fit(self, features: FeatureMatrix, feature_names: Sequence[str]) -> None:
        """Learn from training flows only."""
        ...

    def score(self, features: FeatureMatrix) -> Scores:
        """Score rows without refitting."""
        ...


# Called with keyword hyperparameters, including seed.
DetectorFactory = Callable[..., Detector]

DETECTORS: Registry[DetectorFactory] = Registry("detector")
