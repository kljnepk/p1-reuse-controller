"""Exercise the demonstrator's stage sockets and uncertain responses."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from p1.transport import Workflow, local_workflow


class DemoTransportTests(unittest.TestCase):
    def test_multiple_posts_share_one_stage_connection(self):
        connect = HTTPConnection.connect
        openings = []

        def observe(client):
            openings.append(client.port)
            return connect(client)

        with local_workflow(dict) as flow, patch.object(HTTPConnection, 'connect', observe):
            def run(i):
                frame = {'request': {'index': i}, 'context': 'test'}
                return flow.call('normalize', frame)['request']['index']

            with ThreadPoolExecutor(max_workers=4) as threads:
                self.assertEqual(list(threads.map(run, range(16))), list(range(16)))
            self.assertEqual(flow.calls['normalize'], 16)
            self.assertEqual(openings, [flow.ports['normalize']])

    def test_two_independent_clients_can_share_a_stage(self):
        frame = {'request': {'amount': 7}, 'context': 'test'}
        with local_workflow(dict) as first, closing(Workflow(first.ports)) as second:
            self.assertEqual(first.call('normalize', frame), frame)
            self.assertEqual(second.call('normalize', frame), frame)
            self.assertEqual(first.call('normalize', frame), frame)

    def test_lost_response_does_not_repeat_an_applied_post(self):
        delivered = []
        frame = {'request': {'n': 1}, 'payload': {'n': 1}, 'context': 'test', 'prepared_for': 'test'}

        def target(payload):
            delivered.append(payload['n'])
            return len(delivered)

        receive = HTTPConnection.getresponse

        def lose_response(client):
            with receive(client) as response:
                response.read()
            raise ConnectionError('response lost after delivery')

        with local_workflow(target) as flow:
            with patch.object(HTTPConnection, 'getresponse', lose_response):
                with self.assertRaisesRegex(ConnectionError, 'after delivery'):
                    flow.evaluate(frame)
            self.assertEqual(delivered, [1])
            self.assertEqual(flow.evaluate(frame), 2)
            self.assertEqual(delivered, [1, 1])
