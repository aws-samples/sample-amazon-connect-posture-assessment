"""
Phone-number discovery shared by the journey map, journey findings, and checks.

``ListPhoneNumbersV2`` given an instance ARN "returns only the phone numbers
claimed to the instance"; numbers claimed to a traffic distribution group
(TDG, used by Amazon Connect Global Resiliency) are returned only when the
TDG's ARN is the ``TargetArn``. Listing the instance alone therefore misses
every TDG-claimed number, which made the journey map report that no number
targets a flow on instances whose flow-bound numbers live on a TDG.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# Bounded page pulls; also guards against a repeating NextToken.
_MAX_PAGES = 400


@dataclass
class PhoneNumberListing:
    """Numbers found for an instance, and why some may be missing."""

    numbers: List[Dict[str, Any]] = field(default_factory=list)
    # Human-readable gaps in TDG coverage. The instance's own numbers are
    # never partial: a failure there raises.
    limitations: List[str] = field(default_factory=list)
    tdg_count: int = 0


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
            raise ValueError(f"{operation} returned a repeated NextToken")
        seen.add(token)
    else:
        raise ValueError(f"{operation} still paginating after {_MAX_PAGES} pages")
    return items


def list_instance_phone_numbers(factory, instance_id: str, instance_arn: str) -> PhoneNumberListing:
    """Every number claimed to the instance or to one of its TDGs.

    Errors listing the instance's own numbers propagate, so each caller
    keeps its error policy (access denied vs other). TDG discovery is best
    effort: a failure is recorded as a limitation rather than discarding the
    instance's numbers.
    """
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
    except Exception as e:  # noqa: BLE001
        reason = "access denied" if factory.is_access_denied(e) else type(e).__name__
        listing.limitations.append(
            f"traffic distribution groups could not be listed ({reason}); numbers claimed "
            "to a traffic distribution group may be missing"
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
        except Exception as e:  # noqa: BLE001
            reason = "access denied" if factory.is_access_denied(e) else type(e).__name__
            listing.limitations.append(
                f"numbers on traffic distribution group {tdg.get('Name') or tdg.get('Id')} "
                f"could not be listed ({reason})"
            )
    return listing
