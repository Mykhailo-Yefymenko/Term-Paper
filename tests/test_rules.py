#Tests for the check of rules.json when validation.py starts
import json

import pytest
from pydantic import ValidationError

from validation import load_rules, is_allowed

GOOD_RULE = {
    "resource": "task",
    "operation": "read",
    "role_not": "admin",
    "conditions": [{"field": "owner_id", "equals": "id", "message": "task belongs to another user"}],
}


def write_rules(tmp_path, rule):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"no_rule_message": "no rule allows this action", "rules": [rule]}), encoding="utf-8")
    return path


def changed(**changes):
    rule = json.loads(json.dumps(GOOD_RULE))
    rule.update(changes)
    return rule


def test_project_rules_file_loads():
    assert len(load_rules().rules) >= 1


def test_valid_rule_loads(tmp_path):
    assert len(load_rules(write_rules(tmp_path, GOOD_RULE)).rules) == 1


def test_typo_in_task_field_is_rejected(tmp_path):
    rule = changed(conditions=[{"field": "ownr_id", "equals": "id", "message": "x"}])
    with pytest.raises(ValidationError, match="unknown field 'ownr_id'"):
        load_rules(write_rules(tmp_path, rule))


def test_typo_in_user_attribute_is_rejected(tmp_path):
    rule = changed(conditions=[{"field": "owner_id", "equals": "ID", "message": "x"}])
    with pytest.raises(ValidationError, match="unknown user attribute 'ID'"):
        load_rules(write_rules(tmp_path, rule))


def test_unknown_resource_is_rejected(tmp_path):
    with pytest.raises(ValidationError, match="unknown resource 'project'"):
        load_rules(write_rules(tmp_path, changed(resource="project")))


def test_missing_field_in_record_is_denied():
    user = {"id": 2, "org_id": 1, "role": "user"}
    assert is_allowed("read", {"id": 5, "org_id": 1, "owner_id": 2}, user, "task") is True
    assert is_allowed("read", {"id": 5, "org_id": 1}, user, "task") is False #no owner_id: never allowed
    assert is_allowed("read", {"id": 5, "owner_id": 2}, user, "task") is False #no org_id: never allowed


def test_user_rule_checks_organization_even_if_owner_matches():
    user = {"id": 2, "org_id": 1, "role": "user"}
    foreign = {"id": 9, "org_id": 2, "owner_id": 2} #unclean data: owner id fits, organization does not
    assert is_allowed("read", foreign, user, "task") is False
