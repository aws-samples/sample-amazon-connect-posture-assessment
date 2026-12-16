"""
Phone-number discovery shared by the journey map, journey findings, and checks.

``ListPhoneNumbersV2`` given an instance ARN "returns only the phone numbers
claimed to the instance"; numbers claimed to a traffic distribution group
(TDG, used by Amazon Connect Global Resiliency) are returned only when the
TDG's ARN is the ``TargetArn``. Listing the instance alone therefore misses
every TDG-claimed number, which made the journey map report that no number
targets a flow on instances whose flow-bound numbers live on a TDG.

One rule for TDG gaps, applied by every caller:

* TDGs could not be listed (``tdgs_unknown``): whether any exist is unknown.
  The common instance has none, so the instance's numbers are used as the
  inventory and coverage is not marked incomplete (the same policy as
  ``capacity_checks._instance_has_traffic_distribution_groups``). Callers
  must not *claim* the inventory is complete either: an empty or
  single-country result is qualified with the gap, and a denied permission
  is reported.
* A TDG is known to exist but its numbers could not be listed
  (``known_gap``): numbers are known to be missing, so coverage that
  depends on them is incomplete.
"""

import copy
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from botocore.exceptions import BotoCoreError, ClientError

from .network_resilience import NetworkResilienceError

# Bounded page pulls; also guards against a repeating NextToken.
_MAX_PAGES = 400

TDG_PERMISSION = "connect:ListTrafficDistributionGroups"
NUMBERS_PERMISSION = "connect:ListPhoneNumbersV2"


class PaginationError(Exception):
    """A listing kept paginating past the bound or repeated a token."""


# Failures a TDG listing may raise and still be reported as a gap. Anything
# else (a bug, a StopIteration from a test double) propagates.
_LISTING_ERRORS = (ClientError, BotoCoreError, NetworkResilienceError, PaginationError)


@dataclass
class PhoneNumberListing:
    """Numbers found for an instance, and why some may be missing."""

    numbers: List[Dict[str, Any]] = field(default_factory=list)
    # Human-readable TDG gaps. The instance's own numbers are never partial:
    # a failure listing them raises.
    limitations: List[str] = field(default_factory=list)
    # None when TDGs could not be listed, so the count is unknown.
    tdg_count: Optional[int] = 0
    # A TDG is known to exist but its numbers could not be listed.
    known_gap: bool = False
    denied_permissions: List[str] = field(default_factory=list)

    @property
    def tdgs_unknown(self) -> bool:
        return self.tdg_count is None

    @property
    def complete(self) -> bool:
        return not self.tdgs_unknown and not self.known_gap


def _pages(factory, operation: str, list_key: str, **kwargs) -> List[Dict[str, Any]]:
    client = factory.get_connect_client()
    items: List[Dict[str, Any]] = []
    token: Optional[str] = None
    seen = set()
    for _ in range(_MAX_PAGES):
        call = dict(kwargs, **({"NextToken": token} if token else {}))
        resp = factory.call_api_with_resilience(client, operation, "connect", **call)
        items.extend(resp.get(list_key) or [])
        token = resp.get("NextToken")
        if not token:
            break
        if token in seen:
            raise PaginationError(f"{operation} returned a repeated NextToken")
        seen.add(token)
    else:
        raise PaginationError(f"{operation} still paginating after {_MAX_PAGES} pages")
    return items


# Per-factory cache: the journey map, journey findings and checks all list the
# same instance's numbers, against APIs with low request-rate limits. One
# factory serves one CLI run.
_cache_lock = threading.Lock()
_CACHE_ATTR = "_phone_number_listing_cache"


def list_instance_phone_numbers(factory, instance_id: str, instance_arn: str) -> PhoneNumberListing:
    """Every number claimed to the instance or to one of its TDGs.

    Errors listing the instance's own numbers propagate (and are not cached),
    so each caller keeps its error policy. TDG discovery is best effort, per
    the module rule. Each caller gets its own copy of the cached result.
    """
    key: Tuple[str, str] = (instance_id, instance_arn)
    with _cache_lock:
        cache = factory.__dict__.setdefault(_CACHE_ATTR, {})
        cached = cache.get(key)
    if cached is None:
        cached = _list(factory, instance_id, instance_arn)
        with _cache_lock:
            cache[key] = cached
    return copy.deepcopy(cached)


def _gap_reason(factory, error: Exception) -> Tuple[str, bool]:
    denied = bool(factory.is_access_denied(error))
    return ("access denied" if denied else type(error).__name__), denied


def _list(factory, instance_id: str, instance_arn: str) -> PhoneNumberListing:
    listing = PhoneNumberListing()
    seen_arns = set()

    def _add(numbers: List[Dict[str, Any]]) -> None:
        for number in numbers:
            arn = number.get("PhoneNumberArn") or number.get("PhoneNumberId") or ""
            if arn and arn in seen_arns:
                continue
            seen_arns.add(arn)
            listing.numbers.append(number)

    _add(
        _pages(
            factory,
            "list_phone_numbers_v2",
            "ListPhoneNumbersSummaryList",
            TargetArn=instance_arn,
            MaxResults=1000,
        )
    )

    try:
        tdgs = _pages(
            factory,
            "list_traffic_distribution_groups",
            "TrafficDistributionGroupSummaryList",
            InstanceId=instance_id,
            MaxResults=10,
        )
    except _LISTING_ERRORS as e:
        reason, denied = _gap_reason(factory, e)
        listing.tdg_count = None
        if denied:
            listing.denied_permissions.append(TDG_PERMISSION)
        listing.limitations.append(
            f"traffic distribution groups could not be listed ({reason}); numbers claimed "
            "to a traffic distribution group, if any, are not included"
        )
        return listing

    listing.tdg_count = len(tdgs)
    for tdg in tdgs:
        arn = tdg.get("Arn")
        if not arn:
            continue
        try:
            _add(
                _pages(
                    factory,
                    "list_phone_numbers_v2",
                    "ListPhoneNumbersSummaryList",
                    TargetArn=arn,
                    MaxResults=1000,
                )
            )
        except _LISTING_ERRORS as e:
            reason, denied = _gap_reason(factory, e)
            listing.known_gap = True
            if denied and NUMBERS_PERMISSION not in listing.denied_permissions:
                listing.denied_permissions.append(NUMBERS_PERMISSION)
            listing.limitations.append(
                f"numbers on traffic distribution group {tdg.get('Name') or tdg.get('Id')} "
                f"could not be listed ({reason})"
            )
    return listing
