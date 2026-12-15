from __future__ import annotations

import ipaddress
import json
import os
from functools import lru_cache
from typing import Any

GEO_CACHE_TTL_SECONDS = max(60, int(os.getenv("IP_GEO_CACHE_TTL_SECONDS", "86400")))
_RFC1918 = tuple(ipaddress.ip_network(value) for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
_IPV6_PRIVATE = ipaddress.ip_network("fc00::/7")


def classify_ip(value: str) -> dict[str, Any]:
    address = ipaddress.ip_address(value)
    if address.is_loopback:
        scope = "loopback"
    elif address.is_link_local:
        scope = "link_local"
    elif any(address.version == network.version and address in network for network in (*_RFC1918, _IPV6_PRIVATE)):
        scope = "private"
    elif address.is_multicast or address.is_unspecified or address.is_reserved or not address.is_global:
        scope = "reserved"
    else:
        scope = "public"
    is_public = scope == "public"
    return {
        "ip": str(address), "scope": scope, "is_public": is_public,
        "country_code": None, "asn": None, "asn_org": None,
        "enrichment_source": "local-classifier", "is_ioc": False,
        "reputation": "unknown" if is_public else "internal",
    }


@lru_cache(maxsize=2)
def _reader(path: str):
    import geoip2.database  # type: ignore[import-not-found]

    return geoip2.database.Reader(path)


def _local_geo(ip: str, base: dict[str, Any]) -> dict[str, Any]:
    result = dict(base)
    if not base["is_public"]:
        return result
    city_path, asn_path = os.getenv("GEOIP_CITY_DB_PATH"), os.getenv("GEOIP_ASN_DB_PATH")
    try:
        if city_path and os.path.isfile(city_path):
            record = _reader(city_path).city(ip)
            result["country_code"] = record.country.iso_code
            result["country_name"] = record.country.name
            result["city"] = record.city.name
            result["latitude"] = record.location.latitude
            result["longitude"] = record.location.longitude
            result["enrichment_source"] = "maxmind-local"
    except Exception:
        # Missing optional geoip2, corrupt databases, and addresses absent
        # from a local database all fall back to the local classifier.
        pass
    try:
        if asn_path and os.path.isfile(asn_path):
            record = _reader(asn_path).asn(ip)
            result["asn"] = record.autonomous_system_number
            result["asn_org"] = record.autonomous_system_organization
            result["enrichment_source"] = "maxmind-local"
    except Exception:
        pass
    return result


async def classify_and_enrich_ip(ip: str, redis_client: Any) -> dict[str, Any]:
    """Return local classification, optional local GeoIP, and O(1) IOC metadata."""
    address = ipaddress.ip_address(ip)
    normalized = str(address)
    base = classify_ip(normalized)
    if base["is_public"]:
        cache_key = f"ip:geo:{normalized}"
        cached = await redis_client.get(cache_key) if redis_client is not None else None
        if cached:
            if isinstance(cached, bytes):
                cached = cached.decode("utf-8")
            try:
                cached_metadata = json.loads(cached)
                if isinstance(cached_metadata, dict):
                    base.update(cached_metadata)
            except (TypeError, json.JSONDecodeError):
                pass
        else:
            base.update(_local_geo(normalized, base))
            if redis_client is not None:
                await redis_client.set(cache_key, json.dumps(base, separators=(",", ":")), ex=GEO_CACHE_TTL_SECONDS)
    ioc = None
    if redis_client is not None:
        ioc = await redis_client.get(f"ioc:ip:{normalized}")
    if ioc:
        if isinstance(ioc, bytes):
            ioc = ioc.decode("utf-8")
        try:
            metadata = json.loads(ioc)
        except (TypeError, json.JSONDecodeError):
            metadata = {}
        base.update({
            "is_ioc": True, "ioc_feed": metadata.get("feed"),
            "threat_type": metadata.get("threat_type"),
            "malware_family": metadata.get("malware_family"),
            "ioc_confidence": metadata.get("confidence"), "reputation": "malicious",
        })
    return base


async def enrich_event(event: Any, redis_client: Any) -> Any:
    enrichment: dict[str, Any] = {}
    for field in ("source", "destination"):
        ip = getattr(getattr(event, field, None), "ip", None)
        if ip:
            try:
                enrichment[f"{field}_ip"] = await classify_and_enrich_ip(ip, redis_client)
            except ValueError:
                continue
    event.enrichment = enrichment
    return event
