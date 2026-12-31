from unittest.mock import MagicMock

from pycti.api.opencti_api_pir import OpenCTIApiPir


def test_pir_apply_decisions_sends_mutation_with_id_and_input():
    """The batch mutation is sent with the PIR id and the list of decisions."""
    api = MagicMock()
    api.query.return_value = {
        "data": {"pirApplyDecisions": {"applied": 1, "skipped": 0}}
    }
    decisions = [
        {
            "sourceId": "source-1",
            "explanations": [{"criterion": {"id": "c1"}, "dependencies": []}],
            "unflagCriterionIds": [],
        },
        {
            "sourceId": "source-2",
            "explanations": [],
            "unflagCriterionIds": ["c2"],
        },
    ]

    OpenCTIApiPir(api).pir_apply_decisions(id="pir-id", input=decisions)

    api.query.assert_called_once()
    query, variables = api.query.call_args.args
    assert "pirApplyDecisions" in query
    assert "applied" in query
    assert "skipped" in query
    assert variables == {"id": "pir-id", "input": decisions}
