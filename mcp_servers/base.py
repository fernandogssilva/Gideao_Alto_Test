"""
MCP Base — Servidor MCP JSON-RPC 2.0 sobre stdio.

Implementação mínima do Model Context Protocol para uso local (stdio).
Não requer conexão com a internet.

Uso:
    server = MCPServer("nome", "1.0.0", "descrição")
    server.register_tool("ferramenta", "descrição", schema, handler)
    server.run()
"""
from __future__ import annotations
import sys
import json


class MCPServer:
    def __init__(self, name: str, version: str, description: str):
        self.name = name
        self.version = version
        self.description = description
        self._tools: dict[str, dict] = {}

    def register_tool(
        self,
        name: str,
        description: str,
        input_schema: dict,
        handler_fn,
    ):
        self._tools[name] = {
            "name": name,
            "description": description,
            "inputSchema": {
                "type": "object",
                "properties": input_schema.get("properties", {}),
                "required": input_schema.get("required", []),
            },
            "handler": handler_fn,
        }

    def _read_message(self) -> dict | None:
        while True:
            line = sys.stdin.readline()
            if not line:
                return None
            line = line.strip()
            if line.lower().startswith("content-length:"):
                length = int(line.split(":", 1)[1].strip())
                sys.stdin.readline()
                body = sys.stdin.read(length)
                return json.loads(body)
            if line.startswith("{"):
                return json.loads(line)

    def _write_message(self, msg: dict):
        body = json.dumps(msg, ensure_ascii=False)
        encoded = body.encode("utf-8")
        sys.stdout.buffer.write(
            f"Content-Length: {len(encoded)}\r\n\r\n".encode("utf-8")
        )
        sys.stdout.buffer.write(encoded)
        sys.stdout.buffer.flush()

    def _handle_initialize(self, params: dict) -> dict:
        return {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {
                "name": self.name,
                "version": self.version,
            },
        }

    def _handle_tools_list(self, params: dict) -> dict:
        tools = []
        for t in self._tools.values():
            tools.append({
                "name": t["name"],
                "description": t["description"],
                "inputSchema": t["inputSchema"],
            })
        return {"tools": tools}

    def _handle_tools_call(self, params: dict) -> dict:
        name = params.get("name", "")
        arguments = params.get("arguments", {})
        tool = self._tools.get(name)
        if not tool:
            return {
                "content": [{"type": "text", "text": f"Ferramenta desconhecida: {name}"}],
                "isError": True,
            }
        try:
            result = tool["handler"](arguments)
            if isinstance(result, str):
                text = result
            else:
                text = json.dumps(result, ensure_ascii=False, indent=2)
            return {"content": [{"type": "text", "text": text}]}
        except Exception as exc:
            return {
                "content": [{"type": "text", "text": f"Erro: {exc}"}],
                "isError": True,
            }

    def _dispatch(self, method: str, params: dict) -> dict | None:
        if method == "initialize":
            return self._handle_initialize(params)
        if method == "notifications/initialized":
            return None
        if method == "tools/list":
            return self._handle_tools_list(params)
        if method == "tools/call":
            return self._handle_tools_call(params)
        return None

    def run(self):
        while True:
            msg = self._read_message()
            if msg is None:
                break
            method = msg.get("method", "")
            params = msg.get("params", {})
            msg_id = msg.get("id")

            result = self._dispatch(method, params)

            if msg_id is not None and result is not None:
                self._write_message({
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": result,
                })
