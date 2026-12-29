import threading
from unittest.mock import MagicMock, patch

import pika

from pycti.connector.opencti_connector_helper import ListenQueue


def test_listen_queue_accepts_the_largest_message_the_broker_can_send():
    listen_queue = ListenQueue.__new__(ListenQueue)
    listen_queue.helper = MagicMock()
    listen_queue.exit_event = threading.Event()
    listen_queue.listen_protocol = "AMQP"
    listen_queue.config = {}
    listen_queue.host = "localhost"
    listen_queue.port = 5672
    listen_queue.vhost = "/"
    listen_queue.user = "guest"
    listen_queue.password = "guest"
    listen_queue.use_ssl = False
    captured = []

    def capture_and_stop(parameters):
        captured.append(parameters)
        listen_queue.exit_event.set()
        raise ConnectionError("stop after first attempt")

    with (
        patch("pika.BlockingConnection", side_effect=capture_and_stop),
        patch("time.sleep"),
    ):
        listen_queue.run()

    assert (
        captured[0].max_inbound_message_body_size
        == pika.ConnectionParameters.MAX_INBOUND_MESSAGE_BODY_SIZE_LIMIT
    )
