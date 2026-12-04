"""Intersect the immutable reference floor with separately evaluated team rules."""

from cedarpy import PolicySet, is_authorized

from .identity import ACTOR
from .oauth import CATALOG_SCOPE
from .protocol import TOOL, Refusal

FLOOR = f'''
permit(principal, action == Action::"read", resource == Tool::"catalog_lookup")
when {{ context.scopes.contains("{CATALOG_SCOPE}") }};
'''
TEAM = f'permit(principal == Agent::"{ACTOR}", action == Action::"read", resource);'


class Policy:
    def __init__(self, team):
        self.floor = PolicySet.from_str(FLOOR)
        self.team = PolicySet.from_str(team)

    def check(self, claims):
        scopes = claims["scope"].split()
        if CATALOG_SCOPE not in scopes:
            raise Refusal(403, "insufficient_scope")
        request = {
            "principal": {"type": "Agent", "id": claims["act"]["sub"]},
            "action": {"type": "Action", "id": "read"},
            "resource": {"type": "Tool", "id": TOOL["name"]},
            "context": {"scopes": scopes, "subject": claims["sub"]},
        }
        for layer, policies in (("floor", self.floor), ("team", self.team)):
            try:
                result = is_authorized(request, policies, [])
                if result.diagnostics.errors:
                    raise Refusal(403, "policy_error")
            except (ValueError, RuntimeError) as err:
                raise Refusal(403, "policy_error") from err
            if not result.allowed:
                raise Refusal(403, layer + "_deny")
