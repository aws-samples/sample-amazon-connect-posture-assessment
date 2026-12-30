"""
Cost impact estimation module (Task 10 / Requirement 41).

Provides deterministic, pricing-constant-based estimates for cost findings.
All estimates are clearly labeled approximate and based on published AWS
pricing, never on actual invoices.

Pricing constants are centralized here so they evolve independently of check
logic and can be updated without touching check modules.
"""

from dataclasses import dataclass
from typing import Optional

# Published U.S. DID reference rates for US West (Oregon), verified December 2026.
# https://aws.amazon.com/products/connect/customer/pricing/appendix/#Global_Telephony
DID_DAILY_COST_US = 0.03
TELEPHONY_PER_MINUTE = 0.0022
US_DID_REFERENCE_RATE_SCOPE = "US West (Oregon), December 2026"
AGENT_HANDLED_COST_AVG = 6.0  # Industry average cost per agent-handled contact

DISCLAIMER = "Estimate based on published AWS pricing and detected metrics, not actual invoices."


@dataclass
class CostImpactEstimate:
    """Estimated dollar-cost impact for a finding."""

    monthly_estimate_usd: Optional[float] = None
    calculation_basis: str = ""
    confidence: str = "approximate"  # "approximate" | "unable_to_calculate"
    disclaimer: str = DISCLAIMER


def estimate_unused_numbers_cost(
    unused_count: int,
    country_code: str = "US",
) -> CostImpactEstimate:
    """Apply the US West (Oregon) U.S. DID reference rate for 30 days."""
    if country_code != "US":
        return CostImpactEstimate(
            confidence="unable_to_calculate",
            calculation_basis="Reference pricing is available only for U.S. DID numbers",
        )
    monthly = unused_count * DID_DAILY_COST_US * 30
    return CostImpactEstimate(
        monthly_estimate_usd=round(monthly, 2),
        calculation_basis=(
            f"{unused_count} U.S. DID number(s) x ${DID_DAILY_COST_US}/day x 30 days "
            f"at the published reference rate ({US_DID_REFERENCE_RATE_SCOPE})"
        ),
    )


def estimate_containment_savings(
    monthly_call_volume: int,
    containment_rate: float,
) -> CostImpactEstimate:
    """Estimate deflection savings from improved containment (Req 41.2)."""
    if monthly_call_volume <= 0:
        return CostImpactEstimate(
            confidence="unable_to_calculate",
            calculation_basis="Call volume metrics unavailable",
        )
    deflectable = int(monthly_call_volume * (1.0 - containment_rate))
    monthly = deflectable * AGENT_HANDLED_COST_AVG
    return CostImpactEstimate(
        monthly_estimate_usd=round(monthly, 2),
        calculation_basis=(
            f"{deflectable} deflectable calls x ${AGENT_HANDLED_COST_AVG} avg agent cost"
        ),
    )


def estimate_inbound_hold_telephony_cost(
    avg_hold_minutes: float,
    calls_per_month: int,
) -> CostImpactEstimate:
    """Estimate inbound U.S. DID telephony costs for hold time in US West (Oregon)."""
    if calls_per_month <= 0 or avg_hold_minutes <= 0:
        return CostImpactEstimate(
            confidence="unable_to_calculate",
            calculation_basis="Hold-time or volume metrics unavailable",
        )
    monthly = calls_per_month * avg_hold_minutes * TELEPHONY_PER_MINUTE
    return CostImpactEstimate(
        monthly_estimate_usd=round(monthly, 2),
        calculation_basis=(
            f"{calls_per_month} calls x {avg_hold_minutes:.1f} min hold "
            f"x ${TELEPHONY_PER_MINUTE}/min at the U.S. DID reference rate "
            f"({US_DID_REFERENCE_RATE_SCOPE})"
        ),
    )
