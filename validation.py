#BOLA protection with Pydantic. Rules read from rules.json

import json
from pathlib import Path
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, ValidationError, ValidationInfo, model_validator

RULES_FILE = Path(__file__).parent / "rules.json"
Operation = Literal["create", "read", "update", "delete"]

#The names that rules.json can use to avoid a typo in the names in json file
RESOURCE_FIELDS = {"task": {"org_id", "owner_id"}} #fields of each protected resource
USER_ATTRIBUTES = {"id", "org_id", "role"} #attributes of the user a rule is allowed to compare with


class Condition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field: str
    equals: str
    message: str


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    resource: str
    operation: Operation
    role: Optional[str] = None
    role_not: Optional[str] = None
    description: str = ""
    conditions: list[Condition] = Field(min_length=1) #rule must have at least 1 condition condition

    @model_validator(mode="after")
    def exactly_one_of_role_and_role_not(self):
        if (self.role is None) == (self.role_not is None):
            raise ValueError("a rule needs exactly one of 'role' and 'role_not'")
        return self

    @model_validator(mode="after")
    def names_are_known(self):
        if self.resource not in RESOURCE_FIELDS:
            raise ValueError(f"unknown resource '{self.resource}'")
        for condition in self.conditions:
            if condition.field not in RESOURCE_FIELDS[self.resource]:
                raise ValueError(f"unknown field '{condition.field}' for resource '{self.resource}'")
            if condition.equals not in USER_ATTRIBUTES:
                raise ValueError(f"unknown user attribute '{condition.equals}'")
        return self

    def applies_to(self, user):
        if self.role is not None:
            return user["role"] == self.role
        return user["role"] != self.role_not


class Rules(BaseModel):
    model_config = ConfigDict(extra="forbid")
    no_rule_message: str
    rules: list[Rule]


def load_rules(path=None):
    with open(path or RULES_FILE, encoding="utf-8") as f:
        return Rules.model_validate(json.load(f))


RULES = load_rules()


class Record(BaseModel): #record of tasks that can only be built for a user the rules allow to do the operation.
    model_config = ConfigDict(extra="allow") #keep every field of the record, whatever it's name is

    @model_validator(mode="after")
    def user_may_do_this(self, info: ValidationInfo):
        user, rules = info.context["user"], info.context["rules"]
        operation, resource = info.context["operation"], info.context["resource"]
        record = self.model_dump()

        first_failure = None
        matched = False
        for rule in rules.rules:
            if rule.resource != resource or rule.operation != operation or not rule.applies_to(user):
                continue
            matched = True
            failed = None
            for condition in rule.conditions:
                if condition.field not in record or record[condition.field] != user[condition.equals]:
                    failed = condition.message
                    break
            if failed is None:
                return self #rule fits and all its conditions are true - allowed
            if first_failure is None:
                first_failure = failed
        if not matched:
            raise ValueError(rules.no_rule_message)
        raise ValueError(first_failure)


def denial_reason(operation, record, user, resource): #return None if the action is allowed, otherwise the message from the rules
    try:
        Record.model_validate(record, context={"user": user, "rules": RULES,
                                               "operation": operation, "resource": resource})
    except ValidationError as error:
        message = error.errors()[0]["msg"]
        return message[len("Value error, "):] if message.startswith("Value error, ") else message
    return None


def is_allowed(operation, record, user, resource):
    return denial_reason(operation, record, user, resource) is None