from fuzzer.engine import _apply_field_mutation, _apply_step_mutation


def test_query_flow_mutation_preserves_other_parameters():
    plan = [{"name": "update", "path": "/cart/update/1?quantity=1&source=cart",
             "mutable_field": "quantity", "mutable_in": "query"}]
    _apply_field_mutation(plan, "quantity", -1)
    assert plan[0]["path"] == "/cart/update/1?quantity=-1&source=cart"
    assert "body" not in plan[0]

    _apply_step_mutation(plan, {"step": "update", "field": "quantity", "value": 0})
    assert plan[0]["path"] == "/cart/update/1?quantity=0&source=cart"
