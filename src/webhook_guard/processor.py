"""Deterministic webhook handler registry with simulated transient failures."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


class TransientProcessingError(Exception):
    """Raised when a downstream dependency fails transiently and warrants DLQ capture."""


class UnknownEventTypeError(Exception):
    """Raised when no handler is registered for an incoming event_type."""

    def __init__(self, event_type: str) -> None:
        super().__init__(f"Unsupported webhook event_type: '{event_type}'.")
        self.event_type = event_type


@dataclass(frozen=True, slots=True)
class EventContext:
    """Execution context passed to registered webhook handlers."""

    event_id: str
    event_type: str
    data: dict[str, Any]
    attempt: int
    is_replay: bool


EventHandler = Callable[[EventContext], dict[str, Any]]


def _handle_invoice_paid(ctx: EventContext) -> dict[str, Any]:
    return {
        "action": "ledger.settled",
        "invoice_id": ctx.data.get("invoice_id", ctx.event_id),
        "amount_cents": ctx.data.get("amount_cents", 0),
        "currency": ctx.data.get("currency", "USD"),
        "attempt": ctx.attempt,
        "replayed": ctx.is_replay,
    }


def _handle_subscription_renewed(ctx: EventContext) -> dict[str, Any]:
    return {
        "action": "subscription.extended",
        "subscription_id": ctx.data.get("subscription_id", ctx.event_id),
        "plan": ctx.data.get("plan", "pro"),
        "attempt": ctx.attempt,
        "replayed": ctx.is_replay,
    }


def _handle_payout_completed(ctx: EventContext) -> dict[str, Any]:
    return {
        "action": "payout.disbursed",
        "payout_id": ctx.data.get("payout_id", ctx.event_id),
        "amount_cents": ctx.data.get("amount_cents", 0),
        "currency": ctx.data.get("currency", "USD"),
        "attempt": ctx.attempt,
        "replayed": ctx.is_replay,
    }


def _handle_customer_updated(ctx: EventContext) -> dict[str, Any]:
    return {
        "action": "customer.synced",
        "customer_id": ctx.data.get("customer_id", ctx.event_id),
        "attempt": ctx.attempt,
        "replayed": ctx.is_replay,
    }


_DEFAULT_HANDLERS: dict[str, EventHandler] = {
    "invoice.paid": _handle_invoice_paid,
    "subscription.renewed": _handle_subscription_renewed,
    "payout.completed": _handle_payout_completed,
    "customer.updated": _handle_customer_updated,
}


class EventProcessor:
    """Registry-backed processor with deterministic transient-fault injection."""

    def __init__(
        self,
        *,
        allow_fault_simulation: bool = True,
        include_defaults: bool = True,
    ) -> None:
        self._handlers: dict[str, EventHandler] = (
            dict(_DEFAULT_HANDLERS) if include_defaults else {}
        )
        self._allow_fault_simulation = allow_fault_simulation
        self._scheduled_failures: dict[str, int] = {}

    def register(self, event_type: str, handler: EventHandler) -> None:
        """Register or override the handler for ``event_type``."""
        self._handlers[event_type] = handler

    def supports(self, event_type: str) -> bool:
        """Return ``True`` if a handler exists for ``event_type``."""
        return event_type in self._handlers

    def supported_event_types(self) -> tuple[str, ...]:
        """Return sorted supported event types."""
        return tuple(sorted(self._handlers))

    def schedule_transient_failures(self, event_id: str, failures: int = 1) -> None:
        """Force the first ``failures`` attempts for ``event_id`` to fail transiently."""
        if failures < 0:
            raise ValueError("failures must be non-negative.")
        self._scheduled_failures[event_id] = failures

    def process(self, ctx: EventContext) -> dict[str, Any]:
        """Execute the registered handler after checking deterministic fault triggers."""
        handler = self._handlers.get(ctx.event_type)
        if handler is None:
            raise UnknownEventTypeError(ctx.event_type)

        required_failures = self._scheduled_failures.get(ctx.event_id, 0)
        if self._allow_fault_simulation:
            directive = ctx.data.get("simulate_transient_failures", 0)
            if isinstance(directive, int) and not isinstance(directive, bool) and directive > 0:
                required_failures = max(required_failures, directive)

        if ctx.attempt <= required_failures:
            raise TransientProcessingError(
                f"Simulated downstream timeout for event '{ctx.event_id}' "
                f"(attempt {ctx.attempt} of {required_failures + 1})."
            )

        return handler(ctx)
