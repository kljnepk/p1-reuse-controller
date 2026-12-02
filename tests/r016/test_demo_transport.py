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

    def assert_origin_routes(self, route):
        deliveries = []

        def target(name, payload):
            deliveries.append((name, payload['id']))
            return name

        with local_workflow(lambda payload: target('A', payload)) as flow_a, \
             local_workflow(lambda payload: target('B', payload)) as flow_b:
            ports = {'A': flow_a.ports['origin'], 'B': flow_b.ports['origin']}
            expected = []
            for number, name in enumerate(route):
                with self.subTest(request=number, destination=name):
                    flow_a.ports['origin'] = ports[name]
                    payload = {'id': number}
                    frame = {'request': payload, 'payload': payload,
                             'context': 'route', 'prepared_for': 'route'}
                    expected.append((name, number))
                    self.assertEqual(flow_a.evaluate(frame), name)
                    self.assertEqual(deliveries, expected)

    def test_changing_origin_routes_the_next_request_only_to_the_new_service(self):
        self.assert_origin_routes(('A', 'B'))

    def test_origin_can_return_to_a_previous_port_and_switch_again(self):
        self.assert_origin_routes(('A', 'B', 'B', 'A', 'A', 'B'))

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
