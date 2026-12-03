"""Live integration adapters for M2 (Qdrant, OpenFGA, Redis)."""

from tenantguard.adapters.openfga import OpenFGAAuthorizationAdapter
from tenantguard.adapters.qdrant import LiveFaultConfig, QdrantLiveAdapter, preset_live_fault_config
from tenantguard.adapters.redis_cache import RedisRetrievalCacheAdapter

__all__ = [
    "LiveFaultConfig",
    "OpenFGAAuthorizationAdapter",
    "QdrantLiveAdapter",
    "RedisRetrievalCacheAdapter",
    "preset_live_fault_config",
]
