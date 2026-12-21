# Examples

Each file is complete and runs on its own. All of them read the same settings:

```
pip install ./sdk/python
export AEGIVORN_URL=http://localhost:8000
export AEGIVORN_API_KEY=aeg_live_…
export AEGIVORN_MODEL=openai/gpt-oss-120b   # a model connected under “Model providers”
```

In PowerShell write `$env:AEGIVORN_URL = "http://localhost:8000"`.

| File | Shows | Also needs | Scopes of the key |
| --- | --- | --- | --- |
| [openai_client.py](openai_client.py) | The OpenAI package, pointed at the gateway | `openai` | `gateway` |
| [custom_rag.py](custom_rag.py) | Your own retrieval, without a framework | | `scan`, `gateway` |
| [langchain_rag.py](langchain_rag.py) | LangChain, with retrieved documents scanned | `langchain-openai` | `scan`, `gateway` |
| [llamaindex_rag.py](llamaindex_rag.py) | LlamaIndex, with a node postprocessor | `llama-index-core`, `llama-index-llms-openai-like` | `scan`, `gateway` |
| [tool_agent.py](tool_agent.py) | An agent that asks before it runs a tool | | `tools:authorize` |
| [fastapi_app.py](fastapi_app.py) | A FastAPI service | `fastapi`, `uvicorn` | `scan`, `gateway` |
| [django_app.py](django_app.py) | A Django view, and a webhook receiver | `django` | `scan`, `gateway` |

[docs/integrations.md](../docs/integrations.md) explains the parts they have in common.
