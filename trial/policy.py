"""Reviewed fixture catalog. All names, identities and resources are invented."""

from dataclasses import dataclass


class Denied(Exception):
    """Give the caller no details about missing or inaccessible resources."""


class Unavailable(Exception):
    """An authority or a durable record could not be verified."""


@dataclass(frozen=True)
class Tool:
    description: str
    slot: str
    targets: tuple[str, ...]
    grants: tuple[str, ...]
    restricted: bool = False
    effect: bool = False

    def schema(self, name):
        fields = {"target": {"type": "string", "enum": list(self.targets)}}
        if self.effect:
            fields["reference"] = REFERENCE
        return {
            "name": name,
            "description": self.description,
            "inputSchema": {
                "type": "object",
                "properties": fields,
                "required": list(fields),
                "additionalProperties": False,
            },
        }


REFERENCE = {"type": "string", "pattern": "^[0-9a-f]{32}$"}
PEOPLE = {"ivy-1": "ivy", "ivy-2": "ivy", "kit-1": "kit"}
COMMON = ("company",)
TOOLS = {
    "handbook_read": Tool("Read the fixture handbook.", "wiki", ("welcome",), COMMON),
    "finance_read": Tool(
        "Read a restricted fixture.",
        "finance",
        ("forecast",),
        ("finance-team", "individual"),
        restricted=True,
    ),
    "bulletin_read": Tool("Read a new fixture bulletin.", "wiki", ("latest",), COMMON),
    "fixture_ack": Tool(
        "Record one approved synthetic acknowledgement.",
        "status",
        ("alpha", "beta"),
        ("individual",),
        effect=True,
    ),
}
STATUS = {
    "name": "receipt_status",
    "description": "Check your own fixture operation without repeating it.",
    "inputSchema": {
        "type": "object",
        "properties": {"reference": REFERENCE},
        "required": ["reference"],
        "additionalProperties": False,
    },
}


def initial_gates():
    yield "control", True
    for person in set(PEOPLE.values()):
        yield "person:" + person, True
        yield "grant:" + person + ":company", True
    yield "grant:ivy:individual", True
    yield "grant:ivy:finance-team", True
    for agent in PEOPLE:
        yield "agent:" + agent, True
    for name in TOOLS:
        yield "tool:" + name, name != "bulletin_read"
    for slot in {tool.slot for tool in TOOLS.values()}:
        yield "slot:" + slot, True
