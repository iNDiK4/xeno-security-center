import pytest
from sqlalchemy.dialects import postgresql
from app.services.asset_governance import group_expression


def sql(rules):
    return str(group_expression(rules).compile(dialect=postgresql.dialect(),compile_kwargs={"literal_binds":True}))


def test_dynamic_group_supports_inventory_and_finding_rules():
    expression=sql({"all":[
        {"field":"os_guess","op":"contains","value":"Windows Server"},
        {"field":"criticality","op":"gte","value":3},
        {"field":"finding.severity","op":"in","value":["critical","high"]},
    ]})
    assert "windows server" in expression.lower()
    assert "EXISTS" in expression
    assert "findings" in expression


@pytest.mark.parametrize("rules",[
    {},
    {"all":[{"field":"password","op":"contains","value":"x"}]},
    {"all":[{"field":"hostname","op":"regex","value":".*"}]},
])
def test_dynamic_group_rejects_empty_or_unsafe_rules(rules):
    with pytest.raises(ValueError):group_expression(rules)
