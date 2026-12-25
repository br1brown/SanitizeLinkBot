from __future__ import annotations

# result_cache.py — memoria a breve termine: risultati già calcolati e tentativi già falliti.

import time
from collections import OrderedDict
from collections.abc import Hashable
from typing import Any


class CacheLru:
    """Cache LRU con scadenza.

    functools.lru_cache non funziona sui metodi async e non prevede una scadenza. Con
    OrderedDict: pop + reinserimento sposta una voce in coda, in testa resta la più vecchia.
    """

    def __init__(self, max_voci: int, ttl_sec: float) -> None:
        self._max_voci = max_voci
        self._ttl_sec = ttl_sec
        self._voci: OrderedDict[Hashable, tuple[float, Any]] = OrderedDict()

    def get(self, chiave: Hashable) -> Any | None:
        voce = self._voci.pop(chiave, None)
        if voce is None or voce[0] <= time.monotonic():
            return None
        self._voci[chiave] = voce
        return voce[1]

    def set(self, chiave: Hashable, valore: Any) -> None:
        self._voci.pop(chiave, None)
        self._voci[chiave] = (time.monotonic() + self._ttl_sec, valore)
        while len(self._voci) > max(0, self._max_voci):
            self._voci.popitem(last=False)
