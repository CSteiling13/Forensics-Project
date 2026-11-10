"""Importing this package registers every detector in it."""

from ntad.detectors import ecdf_tail, isolation_forest

__all__ = ["ecdf_tail", "isolation_forest"]
