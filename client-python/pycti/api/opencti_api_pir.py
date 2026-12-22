class OpenCTIApiPir:
    """OpenCTI PIR (Priority Intelligence Requirements) API class.

    Manages PIR decision operations on elements.

    :param api: instance of :py:class:`~pycti.api.opencti_api_client.OpenCTIApiClient`
    :type api: OpenCTIApiClient
    """

    def __init__(self, api):
        """Initialize the OpenCTIApiPir instance.

        :param api: OpenCTI API client instance
        :type api: OpenCTIApiClient
        """
        self.api = api

    def pir_apply_decisions(self, **kwargs):
        """Apply a batch of PIR decisions on several elements.

        :param id: the PIR id
        :type id: str
        :param input: the PIR decisions (list of PirDecisionInput format)
        :type input: list
        :return: the number of applied and skipped decisions
        :rtype: dict
        """
        pir_id = kwargs.get("id", None)
        pir_input = kwargs.get("input", None)
        query = """
            mutation PirApplyDecisions($id: ID!, $input: [PirDecisionInput!]!) {
                pirApplyDecisions(id: $id, input: $input) {
                    applied
                    skipped
                }
            }
           """
        result = self.api.query(
            query,
            {
                "id": pir_id,
                "input": pir_input,
            },
        )
        return result["data"]["pirApplyDecisions"]
