"""Explicit origins of decisions consumed by the control executor."""

from dataclasses import dataclass
from typing import Callable, Protocol

from standpoint.session import digest, json_bytes, require


class DecisionSource(Protocol):
    def decide(self, subject, observation, cancellation): ...


@dataclass(frozen=True)
class SuppliedDecision:
    decision: dict
    proposal_id: str
    request_sha256: str
    persist: Callable[[dict, str], None] | None = None

    @property
    def sha256(self):
        return digest(json_bytes(self.decision, allow_nan=False))


class ExternalDecisionSource:
    def __init__(self, receive):
        self.receive = receive

    def decide(self, task, observation, cancellation):
        require(cancellation is not None and not cancellation.is_set(), "control observation was retired")
        supplied = self.receive(observation)
        require(isinstance(supplied, SuppliedDecision)
                and supplied.decision.get("observation") == observation.identity
                and not cancellation.is_set(), "decision does not claim the live observation")
        return supplied


class ConfiguredPlannerSource:
    def __init__(self, planner):
        self.planner = planner

    @property
    def backend(self):
        return self.planner.backend

    @property
    def retain_native_frame(self):
        return getattr(self.planner, "retain_native_frame", False) is True

    def decide(self, task, observation, cancellation):
        return self.planner.plan(task, observation)

    def feedback(self, detail):
        feedback = getattr(self.planner, "replan_feedback", None)
        if feedback is not None:
            feedback(detail)


class RecordedDecisionSource:
    def __init__(self, recording):
        self.recording = recording

    def decide(self, request, step, trace):
        self.recording.index = step
        return self.recording.next(request, trace)
