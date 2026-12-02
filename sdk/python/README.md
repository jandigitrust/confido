# Python SDK

Install the wheel with the Python Makefile. The package exports collection, expectation preparation, native C/service appraisal and EAR admission.

[Public API and examples](../../docs/protocols/snapshot-sdk.md) · [Build](../../BUILDING.md)

Network collection and remote appraisal are asyncio coroutines accepting a caller-owned `httpx.AsyncClient`; await both operations. Their overall `budget_ms` cancels pending I/O without closing the shared client. See the [SDK examples](../../docs/protocols/snapshot-sdk.md).
