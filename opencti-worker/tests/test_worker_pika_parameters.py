import pika

from worker import Worker


def test_consumers_accept_the_largest_message_the_broker_can_send():
    worker = Worker.__new__(Worker)
    worker.config = {}
    connector_config = {
        "connection": {
            "host": "localhost",
            "port": 5672,
            "vhost": "/",
            "user": "guest",
            "pass": "guest",
            "use_ssl": False,
        }
    }

    parameters = worker.build_pika_parameters(connector_config)

    assert (
        parameters.max_inbound_message_body_size
        == pika.ConnectionParameters.MAX_INBOUND_MESSAGE_BODY_SIZE_LIMIT
    )
