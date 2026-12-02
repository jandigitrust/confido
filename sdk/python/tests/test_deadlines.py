"""Overall network budgets cancel pending I/O and preserve a shared client."""
import asyncio
import time
import unittest

import httpx
from confido_client import InvocationError, _post


class NetworkDeadline(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.handlers = set()

        async def serve(reader, writer):
            task = asyncio.current_task()
            self.handlers.add(task)
            try:
                headers = await reader.readuntil(b"\r\n\r\n")
                if b"/slow " in headers:
                    await asyncio.sleep(.12)
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n")
                    await writer.drain()
                    await asyncio.sleep(.12)
                    writer.write(b"a")
                    await writer.drain()
                    await asyncio.sleep(.35)
                    writer.write(b"b")
                else:
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                await writer.drain()
            except (ConnectionError, asyncio.CancelledError):
                pass
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except ConnectionError:
                    pass
                self.handlers.discard(task)

        self.server = await asyncio.start_server(serve, "127.0.0.1", 0)
        self.endpoint = "http://127.0.0.1:" + str(self.server.sockets[0].getsockname()[1])

    async def asyncTearDown(self):
        self.server.close()
        await self.server.wait_closed()
        tasks = list(self.handlers)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def test_deadline_spans_headers_and_multiple_reads(self):
        async with httpx.AsyncClient(timeout=2, trust_env=False) as client:
            started = time.monotonic()
            slow = asyncio.create_task(_post(client, self.endpoint + "/slow", 300))
            self.assertEqual(await _post(client, self.endpoint + "/fast", 1000), b"ok")
            with self.assertRaises(InvocationError) as error:
                await slow
            self.assertEqual(error.exception.kind, "deadline")
            self.assertLess(time.monotonic() - started, .48)
            self.assertFalse(client.is_closed)
            self.assertEqual(await _post(client, self.endpoint + "/fast", 1000), b"ok")

    async def test_caller_timeout_and_cancellation_are_preserved(self):
        async with httpx.AsyncClient(timeout=.03, trust_env=False) as client:
            with self.assertRaises(InvocationError) as error:
                await _post(client, self.endpoint + "/slow", 1000)
            self.assertEqual(error.exception.kind, "deadline")
            task = asyncio.create_task(_post(client, self.endpoint + "/slow", 1000))
            await asyncio.sleep(.01)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertEqual(await _post(client, self.endpoint + "/fast", 1000), b"ok")
