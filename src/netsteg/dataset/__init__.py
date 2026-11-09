"""Dataset generation for NetSteg-Triage (WS2).

Cover import (T-007/T-008), pixel-domain LSB embedders (T-009), and the labelled
dataset builder with pair-aware splits and a manifest (T-011).
"""
from netsteg.dataset.build import assign_splits, build_dataset, check_leakage
from netsteg.dataset.covers import import_covers
from netsteg.dataset.embed import PIXEL_METHODS, capacity_bits, embed
from netsteg.dataset.interim import make_interim_covers

__all__ = ["embed", "capacity_bits", "PIXEL_METHODS",
           "import_covers", "make_interim_covers",
           "build_dataset", "assign_splits", "check_leakage"]
