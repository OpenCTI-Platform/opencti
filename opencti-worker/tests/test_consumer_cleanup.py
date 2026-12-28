from concurrent.futures import Future
from threading import Event
from unittest.mock import MagicMock, patch

import pytest

from message_queue_consumer import MessageQueueConsumer
from worker import Worker


@pytest.fixture
def connection():
    with patch("message_queue_consumer.pika.BlockingConnection") as connect:
        yield connect.return_value


def consumer(**kwargs):
    return MessageQueueConsumer(
        MagicMock(),
        "push",
        "test-queue",
        MagicMock(),
        MagicMock(),
        MagicMock(),
        **kwargs
    )


def test_consumer_closes_after_queue_removal(connection):
    channel = connection.channel.return_value
    release = Event()

    def idle():
        release.wait(timeout=5)
        yield None, None, None

    channel.consume.return_value = idle()
    instance = consumer()
    instance.request_stop()
    release.set()
    instance.thread.join(timeout=5)
    assert not instance.is_alive()
    channel.close.assert_called_once_with()
    connection.close.assert_called_once_with()


def test_consumer_failure_closes_remaining_resources(connection):
    channel = connection.channel.return_value
    channel.consume.side_effect = RuntimeError("consumer failed")
    channel.close.side_effect = RuntimeError("channel failed")
    close = MagicMock()
    instance = consumer(on_close=close)
    instance.thread.join(timeout=5)
    channel.close.assert_called_once_with()
    connection.close.assert_called_once_with()
    close.assert_called_once_with()


def test_failed_setup_keeps_original_error(connection):
    connection.channel.side_effect = RuntimeError("setup failed")
    connection.close.side_effect = RuntimeError("already disconnected")
    close = MagicMock()
    with pytest.raises(RuntimeError, match="setup failed"):
        consumer(on_close=close)
    connection.close.assert_called_once_with()
    close.assert_called_once_with()


def test_disconnected_consumer_defers_handler_cleanup_until_task_finishes(connection):
    channel = connection.channel.return_value
    channel.consume.return_value = [(MagicMock(delivery_tag=1), MagicMock(), "body")]
    task = Future()
    connection.sleep.side_effect = RuntimeError("disconnected")
    connection.is_open = channel.is_open = False
    close = MagicMock()
    instance = MessageQueueConsumer(
        MagicMock(),
        "push",
        "queue",
        MagicMock(),
        lambda fn: task,
        MagicMock(),
        on_close=close,
    )
    instance.thread.join(timeout=5)
    assert not instance.is_alive()
    connection.sleep.assert_called_once_with(0.05)
    channel.close.assert_not_called()
    connection.close.assert_not_called()
    close.assert_not_called()
    task.set_result(None)
    close.assert_called_once_with()


def test_replacing_dead_consumers_only_closes_private_sessions(connection):
    worker = MagicMock()
    worker.consumers = {}
    worker.opencti_pool_size = 1
    worker.opencti_realtime_pool_size = 1
    worker.listen_pool_size = 1
    worker.api.connector.list.return_value = [
        {
            "id": "connector",
            "connector_priority_group": None,
            "config": {
                "push": "push",
                "listen": "listen",
                "listen_callback_uri": "http://localhost",
                "push_exchange": "push",
                "listen_exchange": "listen",
                "push_routing": "route",
                "dead_letter_routing": "dead",
            },
        }
    ]
    worker.exit_event.is_set.side_effect = [False, False, True]

    def join_consumers(_timeout):
        for instance in worker.consumers.values():
            instance.thread.join(timeout=5)
            assert not instance.is_alive()

    worker.exit_event.wait.side_effect = join_consumers
    clients = [MagicMock(), MagicMock()]
    with patch("push_handler.OpenCTIApiClient", side_effect=clients):
        Worker.start(worker)
    worker.worker_logger.error.assert_not_called()
    assert set(worker.consumers) == {"listen", "push"}
    for client in clients:
        client.session.close.assert_called_once_with()
    worker.api.session.close.assert_not_called()
    assert connection.close.call_count == 4
