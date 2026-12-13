# -*- coding: utf-8 -*-
"""PcapCheck 后端应用包。"""
__version__ = "1.2.1"

# Freeze source metadata when the backend package starts, before report requests.
from . import comparison_context  # noqa: E402,F401
